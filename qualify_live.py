#!/usr/bin/env python3
"""Read-only, foreground lab qualification of Escheator using an approved local Gadget."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import resource
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from dataclasses import replace
from pathlib import Path

import escheator


LIMIT = 1024 * 1024
PHASES = ('cycle_1m', 'restart_before', 'restart_after')


def snapshot(path):
    try:
        with path.open('rb') as f:
            raw = f.read(LIMIT + 1)
    except FileNotFoundError:
        return None
    if len(raw) > LIMIT:
        raise ValueError('summary exceeds size limit')
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError('summary must be an object')
    return result


def valid_summary(s):
    """Check arithmetic and the PoC's report-only contract, not telemetry coverage."""
    if not isinstance(s, dict):
        return False
    try:
        n, used, pending, reviewed = (s[k] for k in ('inventory_count', 'observed_count', 'pending_count', 'last_review_count'))
        c = s['cycle']
        return (all(type(v) is int and v >= 0 for v in (n, used, pending, reviewed))
                and n > 0 and used + pending == n and reviewed <= n
                and c['unit'] == 'minutes' and c['version'] == escheator.STATE_VERSION
                and all(type(c[k]) is int and c[k] >= 0 for k in ('remaining', 'retention', 'cycle', 'gaps', 'policyload'))
                and 1 <= c['remaining'] <= c['retention'] and c['cycle'] >= 1
                and isinstance(c['generation'], str) and isinstance(c['boot_digest'], str)
                and ((c['cycle'] == 1 and c['review_cycle'] is None and c['review_gaps'] is None and reviewed == 0)
                     or (c['cycle'] >= 2 and type(c['review_cycle']) is int and c['review_cycle'] == c['cycle'] - 1
                         and type(c['review_gaps']) is int and c['review_gaps'] >= 0))
                and s['last_review_status'] == ('not_run' if c['review_cycle'] is None else 'not_observed')
                and s['coverage_qualified'] is False and s['automatic_remediation'] is False
                and type(s['dormant_confirmed']) is int and s['dormant_confirmed'] == 0)
    except (KeyError, TypeError, ValueError):
        return False


def target(s, phase):
    if phase not in PHASES or not valid_summary(s) or s.get('mode') != 'live_audited_only':
        return False
    c = s['cycle']
    if phase == 'restart_before':
        return c['retention'] == 2 and c['remaining'] == 1 and c['review_cycle'] is None
    expected = 1 if phase == 'cycle_1m' else 2
    return (c['retention'] == c['remaining'] == expected and c['review_cycle'] == 1 and c['cycle'] == 2)


def cpu_seconds():
    own = resource.getrusage(resource.RUSAGE_SELF)
    child = resource.getrusage(resource.RUSAGE_CHILDREN)
    return own.ru_utime + own.ru_stime, child.ru_utime + child.ru_stime


def run_phase(cfg, directory, phase, timeout, cancelled, control_check=False):
    """Run actual observer in a private state directory; cooperative deadline and shutdown."""
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / 'summary.json'
    endpoint = directory / 'control.sock'
    path.unlink(missing_ok=True)  # Only this experiment's prior snapshot, not its database.
    escheator.STOP = False
    done = threading.Event()
    result = {'phase': phase, 'trigger': 'observer_returned', 'initial': None, 'target': None, 'final': None}
    started = time.monotonic()
    before = cpu_seconds()

    def watch():
        try:
            while not done.is_set():
                if cancelled.is_set():
                    result['trigger'] = 'cancelled'
                    break
                s = snapshot(path)
                if s and s.get('mode') == 'live_audited_only':
                    if result['initial'] is None:
                        result['initial'] = s
                        result['initial_seen_seconds'] = round(time.monotonic() - started, 3)
                    if control_check and 'control_ok' not in result and endpoint.exists():
                        result['control_ok'] = probe_control(endpoint, s)
                    if target(s, phase):
                        result['target'] = s
                        result['target_seen_seconds'] = round(time.monotonic() - started, 3)
                        result['trigger'] = 'target_reached'
                        break
                if time.monotonic() - started >= timeout:
                    result['trigger'] = 'deadline'
                    break
                done.wait(0.2)
            else:
                return
            if not done.is_set():
                escheator.signal_stop()
        except Exception as exc:
            result['trigger'] = 'watch_error'
            result['watch_error'] = type(exc).__name__
            escheator.signal_stop()

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    try:
        if control_check:
            escheator.live(cfg, directory, endpoint)
        else:
            escheator.live(cfg, directory)
    except Exception as exc:
        result['error_type'] = type(exc).__name__
        result['error_detail'] = str(exc)[:300]
    finally:
        done.set()
        watcher.join()
        try:
            result['final'] = snapshot(path)
        except Exception as exc:
            result['snapshot_error'] = type(exc).__name__
        elapsed = time.monotonic() - started
        after = cpu_seconds()
        result['elapsed_seconds'] = round(elapsed, 3)
        result['observer_cpu_seconds'] = round(after[0] - before[0], 3)
        result['waited_children_cpu_seconds'] = round(after[1] - before[1], 3)
    return result


def probe_control(endpoint, expected):
    """Use the real CLI against the running daemon; retain only a boolean verdict."""
    def call(command, *args):
        run = subprocess.run([sys.executable, str(Path(__file__).with_name('escheatorctl.py')),
                              '--socket', str(endpoint), command, '--json', *args],
                             capture_output=True, text=True, timeout=20, check=True)
        return json.loads(run.stdout)
    try:
        status = call('status')
        page = call('inventory', '--limit', '1')
        return (valid_summary(status) and status['inventory_count'] == expected['inventory_count']
                and status['cycle']['generation'] == expected['cycle']['generation']
                and page['generation'] == expected['cycle']['generation'] and len(page['items']) == 1
                and set(page['items'][0]) == {'source_type','target_type','object_class','permission'})
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return False


def control_pass(report):
    if not report.get('control_required'):
        return True
    phases = report['phases']
    return tuple(p['phase'] for p in phases) == PHASES and all(p.get('control_ok') is True for p in phases)


def evaluate(phases):
    """Separate demonstrated accounting from actual positive observations and coverage."""
    checks = {}
    for p in phases:
        first, reached, final = (p.get(k) for k in ('initial', 'target', 'final'))
        name = p['phase']
        ok = (p.get('trigger') == 'target_reached' and not p.get('error_type')
              and valid_summary(first) and target(reached, name) and valid_summary(final)
              and first.get('mode') == 'live_audited_only' and final.get('mode') == 'live_stopped')
        if ok:
            a, b, c = first['cycle'], reached['cycle'], final['cycle']
            ok = (all(a[k] == b[k] == c[k] for k in ('generation', 'boot_digest', 'policyload', 'retention'))
                  and first['inventory_count'] == reached['inventory_count'] == final['inventory_count']
                  and all(b[k] == c[k] for k in ('cycle', 'review_cycle', 'review_gaps', 'remaining'))
                  and reached['last_review_count'] == final['last_review_count'] and c['gaps'] > b['gaps']
                  and final['observed_count'] >= reached['observed_count'])
            if ok and b['review_cycle'] is None:
                ok = reached['observed_count'] >= first['observed_count'] and b['gaps'] >= a['gaps']
            elif ok:
                # Already observed grants in the ending cycle cannot reappear in its review.
                ok = (b['review_gaps'] >= a['gaps']
                      and reached['last_review_count'] <= first['inventory_count'] - first['observed_count'])
        if ok and name == 'cycle_1m':
            ok = a['retention'] == a['remaining'] == 1 and a['review_cycle'] is None
        if ok and name == 'restart_before':
            ok = a['retention'] == a['remaining'] == 2 and a['review_cycle'] is None
        if ok and name == 'restart_after':
            ok = a['retention'] == 2 and a['remaining'] == 1 and a['review_cycle'] is None
        checks[name] = bool(ok)
    by_name = {p['phase']: p for p in phases}
    continuity = False
    if checks.get('restart_before') and checks.get('restart_after'):
        old = by_name['restart_before']['final']
        new = by_name['restart_after']['initial']
        a, b = old['cycle'], new['cycle']
        continuity = (a['generation'] == b['generation'] and a['boot_digest'] == b['boot_digest']
                      and a['policyload'] == b['policyload'] and a['remaining'] == b['remaining'] == 1
                      and b['gaps'] > a['gaps'] and old['inventory_count'] == new['inventory_count']
                      and old['observed_count'] == new['observed_count'])
    checks['restart_continuity'] = continuity
    complete = (tuple(p['phase'] for p in phases) == PHASES
                and all(checks.get(p, False) for p in (*PHASES, 'restart_continuity')))
    completed_reviews = [p['target'] for p in phases if checks.get(p['phase']) and p['phase'] != 'restart_before']
    observed = any(s['last_review_count'] < s['inventory_count'] for s in completed_reviews)
    return {'checks': checks, 'accounting_pass': complete, 'positive_activity_observed': observed,
            'coverage_qualified': False, 'dormancy_qualified': False,
            'status': 'accounting_pass_with_activity' if complete and observed else
                      'accounting_pass_no_positive_activity' if complete else 'incomplete_or_failed'}


def write_evidence(report, output):
    stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    path = output / ('Escheator-Live-Qualification-' + stamp + '-' + uuid.uuid4().hex[:8] + '.zip')
    payload = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
    with path.open('xb') as f:
        os.fchmod(f.fileno(), 0o600)
        with zipfile.ZipFile(f, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('qualification.json', payload)
            z.writestr('sha256.txt', hashlib.sha256(payload).hexdigest() + '  qualification.json\n')
        if os.geteuid() == 0 and os.environ.get('SUDO_UID', '').isdigit() and os.environ.get('SUDO_GID', '').isdigit():
            os.fchown(f.fileno(), int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']))
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path, help='reviewed Escheator configuration')
    parser.add_argument('--output-dir', required=True, type=Path, help='existing evidence destination')
    parser.add_argument('--control-check', action='store_true', help='require real CLI queries during each phase')
    parser.add_argument('--timeout-seconds', type=int, default=180, help='cooperative deadline per phase (90..900)')
    args = parser.parse_args(argv)
    if not 90 <= args.timeout_seconds <= 900:
        parser.error('timeout-seconds must be 90..900')
    if not args.output_dir.is_dir():
        parser.error('output-dir must exist')
    os.umask(0o077)
    cancelled = threading.Event()

    def cancel(*_):
        cancelled.set()
        escheator.signal_stop()

    previous = {sig: signal.signal(sig, cancel) for sig in (signal.SIGINT, signal.SIGTERM)}
    report = {'format_version': 1, 'experiment': 'read_only_live_qualification',
              'started_utc': dt.datetime.now(dt.timezone.utc).isoformat(),
              'kernel': platform.release(), 'python': platform.python_version(),
              'source_sha256': hashlib.sha256(Path(escheator.__file__).read_bytes()).hexdigest(),
              'runner_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'phases': [], 'control_required': args.control_check}
    try:
        cfg = escheator.load_config(args.config)
        report['config_sha256'] = hashlib.sha256(args.config.read_bytes()).hexdigest()
        report['source_types'] = list(cfg.source_types)
        with tempfile.TemporaryDirectory(prefix='escheator-live-lab-') as tmp:
            root = Path(tmp)
            for name, duration, directory in (('cycle_1m', '1m', root/'one'),
                                               ('restart_before', '2m', root/'restart'),
                                               ('restart_after', '2m', root/'restart')):
                if cancelled.is_set():
                    break
                print(json.dumps({'event': 'qualification_phase_start', 'phase': name,
                                  'retention_period': duration}), flush=True)
                phase = run_phase(replace(cfg, retention_period=duration), directory, name, args.timeout_seconds, cancelled, args.control_check)
                report['phases'].append(phase)
                passed = evaluate([phase])['checks'][name]
                print(json.dumps({'event': 'qualification_phase_end', 'phase': name, 'pass': passed, 'control_ok': phase.get('control_ok'),
                                  **{k: phase.get(k) for k in ('trigger', 'elapsed_seconds', 'error_type', 'error_detail')}}), flush=True)
                if not passed:
                    break
    except Exception as exc:
        report['error_type'] = type(exc).__name__
        report['error_detail'] = str(exc)[:300]
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    report['cancelled'] = cancelled.is_set()
    report['result'] = evaluate(report['phases'])
    report['finished_utc'] = dt.datetime.now(dt.timezone.utc).isoformat()
    evidence = write_evidence(report, args.output_dir)
    print(evidence.resolve(), flush=True)
    return 0 if report['result']['accounting_pass'] and report['result']['positive_activity_observed'] and control_pass(report) and not report['cancelled'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
