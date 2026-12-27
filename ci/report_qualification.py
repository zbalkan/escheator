"""Independent read-only review of the VM's bounded qualification artifact."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import zipfile

import qualify_live as qualification

LIMIT = 1024 * 1024


def load_archive(path):
    with zipfile.ZipFile(path) as archive:
        if set(archive.namelist()) != {'qualification.json', 'sha256.txt'} or len(archive.namelist()) != 2:
            raise ValueError('unexpected archive members')
        if archive.getinfo('qualification.json').file_size > LIMIT or archive.getinfo('sha256.txt').file_size > 256:
            raise ValueError('qualification archive exceeds limits')
        raw = archive.read('qualification.json')
        expected = hashlib.sha256(raw).hexdigest() + '  qualification.json\n'
        if archive.read('sha256.txt').decode('ascii') != expected:
            raise ValueError('qualification SHA-256 mismatch')
    report = json.loads(raw)
    if not isinstance(report, dict) or report.get('format_version') != 1:
        raise ValueError('unsupported qualification report')
    return report


def projection(snapshot):
    if not isinstance(snapshot, dict):
        return None
    cycle = snapshot.get('cycle', {})
    metadata = snapshot.get('metadata', {})
    return {**{k: snapshot.get(k) for k in ('mode', 'inventory_count', 'observed_count', 'pending_count',
                                              'last_review_count', 'health_this_process')},
            **{k: cycle.get(k) for k in ('generation', 'boot_digest', 'policyload', 'retention', 'remaining',
                                         'cycle', 'gaps', 'review_cycle', 'review_gaps')},
            **{k: metadata.get(k) for k in ('collector_identity_sha256', 'policy_sha256', 'boolean_sha256')}}


def review(report):
    phases = report['phases']
    result = qualification.evaluate(phases)
    if result != report['result']:
        raise ValueError('stored qualification verdict differs from independent evaluation')
    lines = []
    for phase in phases:
        name = phase['phase']
        lines.append(f"PHASE {name}: {'PASS' if result['checks'].get(name) else 'FAIL'}; trigger={phase.get('trigger')}, elapsed={phase.get('elapsed_seconds')}s, error={phase.get('error_type')}")
        for key in ('initial', 'target', 'final'):
            lines.append(f"  {key}: {json.dumps(projection(phase.get(key)), sort_keys=True)}")
        reached = phase.get('target')
        if name != 'restart_before' and qualification.valid_summary(reached):
            lines.append(f"  positive grants in completed review: {reached['inventory_count'] - reached['last_review_count']}")
    by_name = {p['phase']: p for p in phases}
    before = projection(by_name.get('restart_before', {}).get('final'))
    after = projection(by_name.get('restart_after', {}).get('initial'))
    if before and after:
        for key in ('generation', 'collector_identity_sha256', 'policy_sha256', 'boolean_sha256',
                    'boot_digest', 'policyload', 'retention', 'remaining', 'inventory_count', 'observed_count'):
            if before[key] != after[key]:
                lines.append(f"RESTART CHANGE {key}: before={before[key]} after={after[key]}")
        lines.append(f"RESTART gaps: before={before['gaps']} after={after['gaps']} (must increase)")
    for key in ('accounting_pass', 'positive_activity_observed', 'coverage_qualified', 'dormancy_qualified'):
        lines.append(f"RESULT {key}: {result[key]}")
    if report.get('cancelled'):
        lines.append('RESULT cancelled: True')
    if report.get('control_required'):
        lines.append(f'RESULT control_pass: {qualification.control_pass(report)}')
    ok = result['accounting_pass'] and result['positive_activity_observed'] and qualification.control_pass(report) and not report.get('cancelled')
    return ok, lines, result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='downloaded VM evidence directory')
    args = parser.parse_args(argv)
    files = sorted(args.directory.glob('Escheator-Live-Qualification-*.zip'))
    if len(files) != 1:
        print(f'FAIL: expected one qualification archive, found {len(files)}')
        print('Available evidence:', ', '.join(p.name for p in sorted(args.directory.iterdir())) if args.directory.is_dir() else '(none)')
        return 1
    try:
        ok, lines, result = review(load_archive(files[0]))
    except (OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile) as exc:
        print(f'FAIL: invalid qualification evidence ({type(exc).__name__}): {str(exc)[:300]}')
        return 1
    print('Qualification archive SHA-256 verified')
    print(*lines, sep='\n')
    activity = args.directory / 'ssh-activity.log'
    if activity.is_file():
        records = activity.read_text(encoding='utf-8').splitlines()
        print('SSH sessions:', sum(s.endswith('ssh_session=success') for s in records), 'successful,',
              sum(s.endswith('ssh_session=failure') for s in records), 'failed')
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
            summary.write('## Live qualification checks\n\n| Check | Result |\n|---|---|\n')
            for name in ('cycle_1m', 'restart_before', 'restart_after', 'restart_continuity'):
                summary.write(f"| {name} | {'PASS' if result['checks'].get(name) else 'FAIL'} |\n")
            summary.write(f"| Positive activity | {'PASS' if result['positive_activity_observed'] else 'FAIL'} |\n")
            summary.write('\nCoverage and dormancy remain unqualified. See the review job log for comparison of restart identities and evidence.\n')
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
