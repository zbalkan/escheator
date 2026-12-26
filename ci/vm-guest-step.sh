#!/usr/bin/env bash
source "$(dirname "$0")/vm-common.sh"
# Exact script allowlist; no arbitrary commands or remote targets.
case "${1:-}" in
    packages) script=packages; limit=600; log=04-packages ;;
    kernel) script=kernel; limit=60; log=05-kernel ;;
    collector-binary) script=collector-binary; limit=300; log=06-collector-binary ;;
    collector-image) script=collector-image; limit=300; log=07-collector-image ;;
    fixture) script=fixture; limit=300; log=08-audit-fixture ;;
    identity) script=identity; limit=120; log=09-collector-identity ;;
    audit-summary) script=audit-summary; limit=60; log=11-audit-summary ;;
    *) echo 'Unknown guest stage' >&2; exit 2 ;;
esac
log_step "$log"
vm_running
sshvm "cd ~/escheator-ci && timeout $limit sudo bash guest/$script.sh"
finish_step "$log"
