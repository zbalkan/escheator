#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
# Check the actual application identity against the independently pinned manifest.
.venv/bin/python - <<'PY'
import json
from pathlib import Path
import escheator as e
cfg=e.load_config(Path('lab.toml'))
rows=[]
for attempt in (1, 2):
    row={'collector_identity': e.collector_identity(cfg), 'manifest_digest': e.collector_manifest(cfg),
         'binary_sha256': e.collector_binary_digest(), 'version_sha256': e.digest(e.command(['ig','version']).strip())}
    print(json.dumps({'attempt':attempt,**row},sort_keys=True),flush=True)
    rows.append(row)
changed=[k for k in rows[0] if rows[0][k]!=rows[1][k]]
print(json.dumps({'changed_components':changed},sort_keys=True),flush=True)
raise SystemExit(1 if changed else 0)
PY
