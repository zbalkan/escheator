"""Bounded aggregate audit witness for the disposable SSH test fixture."""
import argparse
import json
import re
from pathlib import Path


def summarize(path, start):
    result = {'source': 'current guest audit.log only, since audit fixture setup', 'readable': False,
              'bounded': False, 'matching_granted_read': 0, 'matching_denied_read': 0,
              'matching_granted_accept': 0, 'matching_denied_accept': 0, 'avc_records_since_start': 0}
    if path.is_file():
        with path.open('rb') as f:
            result['readable'] = True
            n = f.seek(0, 2)
            if n > 16 * 1024 * 1024:
                result['bounded'] = True
                f.seek(n - 16 * 1024 * 1024)
                f.readline()
            else:
                f.seek(0)
            for raw in f:
                if b'type=AVC ' not in raw:
                    continue
                when = re.search(rb'msg=audit\((\d+)\.', raw)
                if not when or int(when[1]) < start:
                    continue
                result['avc_records_since_start'] += 1
                if not re.search(rb'\bscontext=[^\s:]+:[^\s:]+:sshd_t:', raw):
                    continue
                decision = re.search(rb'avc:\s+(granted|denied)\s+\{([^}]+)\}', raw)
                if not decision:
                    continue
                for target, klass, perm in ((b'ssh_home_t', b'file', b'read'),
                                            (b'sshd_t', b'tcp_socket', b'accept')):
                    if (re.search(rb'\btcontext=[^\s:]+:[^\s:]+:' + target + rb':', raw)
                            and re.search(rb'\btclass=' + klass + rb'(?:\s|$)', raw)
                            and perm in decision[2].split()):
                        result['matching_' + decision[1].decode('ascii') + '_' + perm.decode('ascii')] += 1
    return result


def witnessed(result):
    return bool(result['readable'] and (result['matching_granted_read'] or result['matching_granted_accept']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('audit_log', type=Path)
    parser.add_argument('start_file', type=Path)
    args = parser.parse_args()
    result = summarize(args.audit_log, int(args.start_file.read_text()))
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if witnessed(result) else 1


if __name__ == '__main__':
    raise SystemExit(main())
