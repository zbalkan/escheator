#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
# Independent, aggregate-only diagnostic. No raw audit records are uploaded.
# This verifies only the independent audit fixture, never general coverage.
status=0
.venv/bin/python audit_evidence.py /var/log/audit/audit.log audit_fixture_start || status=$?
if command -v auditctl >/dev/null; then
    echo 'Read-only audit subsystem counters'
    auditctl -s || echo 'Audit counters unavailable'
fi
exit "$status"
