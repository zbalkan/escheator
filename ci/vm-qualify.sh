#!/usr/bin/env bash
source "$(dirname "$0")/vm-common.sh"
log_step 10-qualification
vm_running
# Repeated legitimate SSH sessions against the private VM, with bounded diagnostic
# counters. A transient failure must not silently stop subsequent attempts.
(
    while :; do
        if sshvm true >/dev/null 2>&1; then status=success; else status=failure; fi
        printf '%s ssh_session=%s\n' "$(date -u +%FT%TZ)" "$status"
        sleep 5
    done
) > "$EVIDENCE/ssh-activity.log" 2>&1 &
load_pid=$!
cleanup_load() {
    kill "$load_pid" 2>/dev/null || true
    wait "$load_pid" 2>/dev/null || true
    printf 'SSH successes: '; grep -c 'ssh_session=success' "$EVIDENCE/ssh-activity.log" || true
    printf 'SSH failures: '; grep -c 'ssh_session=failure' "$EVIDENCE/ssh-activity.log" || true
}
trap cleanup_load EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Python's per-phase cooperative deadline is unchanged. Record the actual exit code.
sshvm 'cd ~/escheator-ci && timeout --signal=INT 660 sudo bash guest/qualify.sh'
finish_step 10-qualification
