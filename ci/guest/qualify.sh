#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
test -f lab.toml
test -d evidence
# The same controller still enforces the three-phase accounting and activity gates.
.venv/bin/python qualify_live.py --config lab.toml --output-dir evidence --timeout-seconds 180 --control-check
