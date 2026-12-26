#!/usr/bin/env bash
# Shared host helpers. Sourced only by the disposable CI runner's VM tasks.
set -Eeuo pipefail
umask 077
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
: "${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is required}"
VM_WORK="$RUNNER_TEMP/escheator-live-vm"
EVIDENCE="$GITHUB_WORKSPACE/live-vm-evidence"
VM_IMAGE=Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2
VM_CHECKSUM=Fedora-Cloud-44-1.7-x86_64-CHECKSUM
VM_BASE=https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images
mkdir -p "$EVIDENCE"
trap 'rc=$?; printf "ERROR %s:%s (exit %s)\n" "${BASH_SOURCE[0]}" "$LINENO" "$rc" >&2' ERR

log_step() {
    exec > >(tee -a "$EVIDENCE/$1.log") 2>&1
    printf 'START %s %s\n' "$1" "$(date -u +%FT%TZ)"
}

finish_step() { printf 'COMPLETE %s %s\n' "$1" "$(date -u +%FT%TZ)"; }
ssh_opts=(-o ControlMaster=no -o ControlPath=none -i "$VM_WORK/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$VM_WORK/known_hosts" -o ConnectTimeout=5 -o ServerAliveInterval=10 -o ServerAliveCountMax=3)
sshvm() { ssh "${ssh_opts[@]}" -p 2222 fedora@127.0.0.1 "$@"; }
scpvm() { scp "${ssh_opts[@]}" -P 2222 "$@"; }
vm_running() {
    local pid
    [[ -r "$VM_WORK/qemu.pid" ]] && read -r pid < "$VM_WORK/qemu.pid" && [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}
