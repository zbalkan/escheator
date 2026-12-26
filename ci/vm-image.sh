#!/usr/bin/env bash
source "$(dirname "$0")/vm-common.sh"
log_step 01-image
mkdir -m 700 "$VM_WORK"
fetch() { curl --fail --location --retry 3 --connect-timeout 20 --max-time 420 --proto '=https' --proto-redir '=https' "$1" -o "$2"; }
echo 'Download pinned Fedora cloud image and signed checksums'
fetch "$VM_BASE/$VM_IMAGE" "$VM_WORK/$VM_IMAGE"
fetch "$VM_BASE/$VM_CHECKSUM" "$VM_WORK/$VM_CHECKSUM"
fetch https://fedoraproject.org/fedora.gpg "$VM_WORK/fedora.gpg"
cd "$VM_WORK"
gpgv --keyring "$VM_WORK/fedora.gpg" --output verified-checksums "$VM_CHECKSUM"
sha256sum --check --ignore-missing verified-checksums
printf '%s  %s\n' 28680fe5b371a5a82ebf43a31926e086a168e59949d03969c5093e7071f90b7f "$VM_IMAGE" | sha256sum --check
qemu-img resize "$VM_IMAGE" 14G
qemu-img info "$VM_IMAGE"
finish_step 01-image
