#!/usr/bin/env bash
source "$(dirname "$0")/vm-common.sh"
log_step 02-boot
ssh-keygen -q -t ed25519 -N '' -f "$VM_WORK/id_ed25519"
cat > "$VM_WORK/user-data" <<CONFIG
#cloud-config
users:
  - default
ssh_pwauth: false
ssh_authorized_keys:
  - $(cat "$VM_WORK/id_ed25519.pub")
CONFIG
printf 'instance-id: escheator-ci\nlocal-hostname: escheator-ci\n' > "$VM_WORK/meta-data"
cloud-localds "$VM_WORK/seed.img" "$VM_WORK/user-data" "$VM_WORK/meta-data"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then accel=kvm; cpu=host; else accel=tcg; cpu=max; fi
printf 'Guest acceleration: %s\n' "$accel"
qemu-system-x86_64 -machine "accel=$accel" -cpu "$cpu" -smp 2 -m 4096 \
  -drive "file=$VM_WORK/$VM_IMAGE,format=qcow2,if=virtio" \
  -drive "file=$VM_WORK/seed.img,format=raw,if=virtio,readonly=on" \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 \
  -display none -monitor none -serial "file:$VM_WORK/serial.log" -daemonize -pidfile "$VM_WORK/qemu.pid"
vm_running
finish_step 02-boot
