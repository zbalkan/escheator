#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
# Hash components only, never raw metadata or policy. This is diagnostic; it
# neither changes the production identity algorithm nor bypasses verification.
.venv/bin/python - <<'PY'
import json
from pathlib import Path
import escheator as e
cfg=e.load_config(Path('lab.toml'))
rows=[]
for attempt in (1, 2):
    e.command(e.collector_args(cfg)+['--help'])
    metadata=e.command(['ig','image','inspect',cfg.gadget,'--auto-mount-filesystems=false','-o','json'])
    version=e.command(['ig','version'])
    row={'collector_identity': e.digest([cfg.gadget,version,metadata]), 'version_sha256': e.digest(version),
         'metadata_raw_sha256': e.digest(metadata), 'metadata_canonical_sha256': e.digest(json.loads(metadata))}
    print(json.dumps({'attempt':attempt,**row},sort_keys=True),flush=True)
    rows.append(row)
changed=[k for k in rows[0] if rows[0][k]!=rows[1][k]]
print(json.dumps({'changed_components':changed},sort_keys=True),flush=True)
raise SystemExit(1 if changed else 0)
PY
