"""Disposable-VM experiment: audited delivery vs ordinary authorised activity.

No raw audit/collector records are persisted. Only the existing audit-only CI
fixture is removed and restored; no permission or enforcement changes are made.
"""
import argparse
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import subprocess
import time

from escheator import Framer, Grant, collector_args, load_config, positive_grants

NAMES = ('audited_before', 'ordinary', 'audited_after')
TARGET = Grant('sshd_t', 'sshd_t', 'tcp_socket', 'accept')
COUNT = 12
AUDIT_LIMIT = 2 * 1024 * 1024
FIXTURE = Path('escheator_ci_audit.cil')
FIXTURE_TEXT = '(auditallow sshd_t ssh_home_t (file (read)))\n(auditallow sshd_t sshd_t (tcp_socket (accept)))\n'


def audit_accept(row):
    if not re.search(rb'(?:^|\s)type=AVC\s', row):
        return False
    decision = re.search(rb'avc:\s+granted\s+\{([^}]+)\}', row)
    return bool(decision and b'accept' in decision[1].split()
                and re.search(rb'\bscontext=[^\s:]+:[^\s:]+:sshd_t:', row)
                and re.search(rb'\btcontext=[^\s:]+:[^\s:]+:sshd_t:', row)
                and re.search(rb'\btclass=tcp_socket(?:\s|$)', row))


def gadget_accept(event):
    return TARGET in positive_grants(event)


def audit_mark(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size


def audit_since(path, mark):
    with path.open('rb') as f:
        info = os.fstat(f.fileno())
        size = info.st_size - mark[2]
        if (info.st_dev, info.st_ino) != mark[:2] or not 0 <= size <= AUDIT_LIMIT:
            raise ValueError('audit window rotated, truncated or exceeded bound')
        f.seek(mark[2]); data = f.read(size)
        if len(data) != size or (data and not data.endswith(b'\n')):
            raise ValueError('incomplete audit window')
    return sum(audit_accept(row) for row in data.splitlines())


def evaluate(windows):
    valid = (tuple(w.get('name') for w in windows) == NAMES
             and all(w.get('attempted') == COUNT and w.get('successful') == COUNT
                     and type(w.get('invalid')) is int and w['invalid'] == 0
                     and type(w.get('audit_lost_delta')) is int and w['audit_lost_delta'] == 0
                     and w.get('policy_verified') is True
                     and type(w.get('audit_accept')) is int and 0 <= w['audit_accept'] <= COUNT
                     and type(w.get('gadget_accept')) is int and w['gadget_accept'] >= 0
                     for w in windows)
             and windows[0]['audit_accept'] == windows[2]['audit_accept'] == COUNT)
    delivery = bool(valid and all(w['gadget_accept'] == w['audit_accept'] for w in (windows[0],windows[2])))
    ordinary_missing = bool(valid and windows[1]['audit_accept'] == windows[1]['gadget_accept'] == 0)
    return {'experiment_valid': bool(valid), 'audited_delivery_matches': delivery,
            'ordinary_activity_unobserved': ordinary_missing, 'coverage_qualified': False}


def admin(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, timeout=90).stdout


def verify_fixture(enabled):
    if admin('getenforce').strip() != 'Enforcing':
        return False
    args = ('-s','sshd_t','-t','sshd_t','-c','tcp_socket','-p','accept','/sys/fs/selinux/policy')
    allowed = any(line.startswith('allow ') for line in admin('sesearch','-A',*args).splitlines())
    audited = any(line.startswith('auditallow ') for line in admin('sesearch','--auditallow',*args).splitlines())
    return allowed and audited == enabled


def audit_lost():
    match = re.search(r'^lost\s+(\d+)$', admin('auditctl','-s'), re.M)
    if match is None:
        raise ValueError('audit lost counter unavailable')
    return int(match[1])


def local_accept():
    # Only the disposable guest's already-running SSH listener, no authentication.
    try:
        with socket.create_connection(('127.0.0.1',22), timeout=3) as sock:
            with sock.makefile('rb') as stream:
                return stream.readline(256).startswith(b'SSH-')
    except OSError:
        return False


class Collector:
    def __init__(self, cfg):
        self.cfg = cfg
        self.framer = Framer()
        self.accepts = 0
        self.invalid = 0

    def __enter__(self):
        self.child = subprocess.Popen(collector_args(self.cfg), stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.child.stdout, selectors.EVENT_READ)
        return self

    def __exit__(self, *_):
        self.selector.close()
        if self.child.poll() is None:
            try: os.killpg(self.child.pid, signal.SIGINT)
            except ProcessLookupError: pass
            try: self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill(); self.child.wait(timeout=5)
        self.child.stdout.close()

    def drain(self, seconds):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if self.child.poll() is not None:
                raise RuntimeError('collector exited')
            if self.selector.select(timeout=min(.2, max(0, until-time.monotonic()))):
                chunk = os.read(self.child.stdout.fileno(), 65536)
                if not chunk:
                    raise RuntimeError('collector stream closed')
                for event in self.framer.feed(chunk):
                    try: self.accepts += int(gadget_accept(event))
                    except (ValueError, UnicodeError, RecursionError): self.invalid += 1

    def invalid_total(self):
        return self.invalid + self.framer.invalid

    def wait_for_positive(self):
        until = time.monotonic() + 90
        before = self.accepts
        while time.monotonic() < until:
            local_accept()
            self.drain(2)
            if self.accepts > before:
                return
        raise RuntimeError('no positive readiness witness')


def measure(collector, path, name, enabled):
    verified = verify_fixture(enabled)
    collector.drain(5)  # discard prior-control traffic and delayed delivery
    start = audit_mark(path)
    before, invalid, lost = collector.accepts, collector.invalid_total(), audit_lost()
    successful = 0
    for _ in range(COUNT):
        successful += int(local_accept())
        collector.drain(.25)
    collector.drain(5)  # bounded drain, not a proven loss-free delivery barrier
    audit = audit_since(path, start)
    delta_lost = audit_lost()-lost
    row = {'name': name, 'attempted': COUNT, 'successful': successful, 'audit_accept': audit,
           'gadget_accept': collector.accepts-before, 'invalid': collector.invalid_total()-invalid,
           'policy_verified': verified and verify_fixture(enabled) and delta_lost == 0,
           'audit_lost_delta': delta_lost}
    print(json.dumps({'telemetry_window': row}, sort_keys=True), flush=True)
    return row


def experiment(cfg, audit_path):
    # Hard-coded VM guard and exact known fixture; never run against arbitrary hosts.
    if socket.gethostname().split('.')[0] != 'escheator-ci' or os.geteuid() != 0:
        raise RuntimeError('requires the disposable CI guest')
    if FIXTURE.read_text() != FIXTURE_TEXT or not verify_fixture(True):
        raise RuntimeError('expected audited-only fixture missing')
    windows = []
    removed = False
    try:
        with Collector(cfg) as collector:
            collector.wait_for_positive()
            windows.append(measure(collector, audit_path, 'audited_before', True))
            # Restore the original audit visibility, not access restrictions.
            admin('semodule','-r','escheator_ci_audit'); removed = True
            windows.append(measure(collector, audit_path, 'ordinary', False))
            admin('semodule','-i',str(FIXTURE)); removed = False
            collector.wait_for_positive()
            windows.append(measure(collector, audit_path, 'audited_after', True))
    finally:
        if removed:
            admin('semodule','-i',str(FIXTURE))
        if not verify_fixture(True):
            raise RuntimeError('audit-only fixture restoration not verified')
    return windows


def review_log(path):
    with path.open('rb') as f:
        raw = f.read(256*1024+1)
    if len(raw) > 256*1024:
        raise ValueError('telemetry evidence exceeds bound')
    windows, stored = [], []
    for line in raw.splitlines():
        if line.startswith(b'{'):
            item = json.loads(line)
            if 'telemetry_window' in item: windows.append(item['telemetry_window'])
            if 'telemetry_result' in item: stored.append(item['telemetry_result'])
    result = evaluate(windows)
    if stored != [result]:
        raise ValueError('telemetry evidence missing or inconsistent')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--config', type=Path)
    mode.add_argument('--review', type=Path)
    args = parser.parse_args()
    if args.review:
        result = review_log(args.review)
    else:
        result = evaluate(experiment(load_config(args.config), Path('/var/log/audit/audit.log')))
    print(json.dumps({'telemetry_result': result}, sort_keys=True), flush=True)
    # Experiment validity and audited delivery are gates, not a claim that the
    # ordinary grant is unused; explicitly reject comprehensive qualification.
    return 0 if result['experiment_valid'] and result['audited_delivery_matches'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
