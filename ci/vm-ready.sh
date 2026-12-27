#!/usr/bin/env bash
source "$(dirname "$0")/vm-common.sh"
log_step 03-readiness
for attempt in $(seq 1 90); do
    if sshvm true 2>/dev/null; then
        printf 'SSH ready at attempt %s\n' "$attempt"
        break
    fi
    if ! vm_running; then echo 'Guest stopped before SSH readiness' >&2; exit 1; fi
    if (( attempt % 10 == 0 )); then printf 'Waiting for SSH: attempt %s/90\n' "$attempt"; fi
    sleep 5
done
sshvm true
sshvm 'timeout 300 cloud-init status --wait'
sshvm 'hostname -s; uname -r; getenforce; test "$(hostname -s)" = escheator-ci && test "$(getenforce)" = Enforcing'
sshvm 'mkdir -p ~/escheator-ci/guest'
scpvm src/escheator.py src/control.py src/escheatorctl.py src/qualify_live.py requirements.txt ci/audit_evidence.py ci/telemetry_experiment.py fedora@127.0.0.1:escheator-ci/
scpvm ci/guest/*.sh fedora@127.0.0.1:escheator-ci/guest/
finish_step 03-readiness
