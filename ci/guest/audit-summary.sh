#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
# Independent, aggregate-only diagnostic. No raw audit records are uploaded.
# This intentionally does not qualify coverage or change the controller verdict.
.venv/bin/python - <<'PY'
from pathlib import Path
import json
import re

start = int(Path('audit_fixture_start').read_text())
path = Path('/var/log/audit/audit.log')
result = {'source': 'current guest audit.log only, since audit fixture setup', 'readable': False,
          'bounded': False, 'matching_granted_read': 0, 'matching_denied_read': 0}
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
            if b'type=AVC ' not in raw or b' tclass=file' not in raw:
                continue
            when = re.search(rb'msg=audit\((\d+)\.', raw)
            if not when or int(when[1]) < start:
                continue
            if not re.search(rb'\bscontext=[^\s:]+:[^\s:]+:sshd_t:', raw):
                continue
            if not re.search(rb'\btcontext=[^\s:]+:[^\s:]+:ssh_home_t:', raw):
                continue
            decision = re.search(rb'avc:\s+(granted|denied)\s+\{([^}]+)\}', raw)
            if decision and b'read' in decision[2].split():
                result['matching_' + decision[1].decode('ascii') + '_read'] += 1
print(json.dumps(result, sort_keys=True))
PY
if command -v auditctl >/dev/null; then
    echo 'Read-only audit subsystem counters'
    auditctl -s || echo 'Audit counters unavailable'
fi
