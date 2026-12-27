#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
test -f lab.toml
.venv/bin/python telemetry_experiment.py --config lab.toml
