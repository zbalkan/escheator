#!/usr/bin/env bash
# Disposable guest only. Do not mount the checkout or instrument the runner kernel.
set -euo pipefail
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/escheator-vm.XXXXXX")
evidence="$PWD/live-vm-evidence"
mkdir -p "$evidence"
qemu_pid=
load_pid=
cleanup() {
    if [[ -n "$load_pid" ]]; then kill "$load_pid" 2>/dev/null || true; wait "$load_pid" 2>/dev/null || true; fi
    if [[ -n "$qemu_pid" ]]; then kill "$qemu_pid" 2>/dev/null || true; fi
    if [[ -f "$work/serial.log" ]]; then tail -c 65536 "$work/serial.log" > "$evidence/guest-serial-tail.txt"; fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
exec > >(tee "$evidence/host.log") 2>&1

# Fedora 44 GA cloud base, pinned to the published SHA-256, with signed checksum verification.
image=Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2
checks=Fedora-Cloud-44-1.7-x86_64-CHECKSUM
base=https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images
fetch() { curl --fail --location --retry 3 --connect-timeout 20 --max-time 420 --proto '=https' --proto-redir '=https' "$1" -o "$2"; }
fetch "$base/$image" "$work/$image"
fetch "$base/$checks" "$work/$checks"
fetch https://fedoraproject.org/fedora.gpg "$work/fedora.gpg"
(cd "$work" && gpgv --keyring "$work/fedora.gpg" --output verified-checksums "$checks" && sha256sum --check --ignore-missing verified-checksums && printf '%s  %s\n' 28680fe5b371a5a82ebf43a31926e086a168e59949d03969c5093e7071f90b7f "$image" | sha256sum --check)
qemu-img resize "$work/$image" 14G
ssh-keygen -q -t ed25519 -N '' -f "$work/id_ed25519"
cat > "$work/user-data" <<EOF
#cloud-config
users:
  - default
ssh_pwauth: false
ssh_authorized_keys:
  - $(cat "$work/id_ed25519.pub")
EOF
printf 'instance-id: escheator-ci\nlocal-hostname: escheator-ci\n' > "$work/meta-data"
cloud-localds "$work/seed.img" "$work/user-data" "$work/meta-data"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then accel=kvm; cpu=host; else accel=tcg; cpu=max; fi
printf 'Guest acceleration: %s\n' "$accel"
qemu-system-x86_64 -machine "accel=$accel" -cpu "$cpu" -smp 2 -m 4096 \
  -drive "file=$work/$image,format=qcow2,if=virtio" \
  -drive "file=$work/seed.img,format=raw,if=virtio,readonly=on" \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 \
  -display none -monitor none -serial "file:$work/serial.log" -daemonize -pidfile "$work/qemu.pid"
qemu_pid=$(cat "$work/qemu.pid")
opts=(-i "$work/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$work/known_hosts" -o ConnectTimeout=5 -o ServerAliveInterval=10 -o ServerAliveCountMax=3)
sshvm() { ssh "${opts[@]}" -p 2222 fedora@127.0.0.1 "$@"; }
for attempt in $(seq 1 90); do
    if sshvm true 2>/dev/null; then break; fi
    if ! kill -0 "$qemu_pid" 2>/dev/null; then echo 'Guest stopped before SSH readiness'; exit 1; fi
    sleep 5
done
sshvm true
sshvm 'timeout 300 cloud-init status --wait'
sshvm 'mkdir -p ~/escheator-ci'
scp "${opts[@]}" -P 2222 escheator.py qualify_live.py requirements.txt ci/live-vm-guest.sh fedora@127.0.0.1:escheator-ci/
# Setup first; no policy reloads or package changes during the actual observation.
sshvm 'cd ~/escheator-ci && timeout 600 sudo bash live-vm-guest.sh prepare' | tee "$evidence/guest-setup.log"
# Normal public-key SSH sessions against our own loopback-only VM provide the approved activity.
(while sshvm true; do sleep 5; done) >/dev/null 2>&1 &
load_pid=$!
set +e
sshvm 'cd ~/escheator-ci && timeout --signal=INT 660 sudo bash live-vm-guest.sh qualify' | tee "$evidence/guest-qualification.log"
rc=${PIPESTATUS[0]}
set -e
kill "$load_pid" 2>/dev/null || true
wait "$load_pid" 2>/dev/null || true
load_pid=
# Preserve failure evidence too. Do not copy policy contents or raw audit streams.
if sshvm 'test -d ~/escheator-ci/evidence'; then
    scp "${opts[@]}" -P 2222 'fedora@127.0.0.1:escheator-ci/evidence/*' "$evidence/"
fi
sshvm 'getenforce; uname -r' | tee "$evidence/guest-final.txt"
test "$(head -n1 "$evidence/guest-final.txt")" = Enforcing
if [[ "$rc" -ne 0 ]]; then exit "$rc"; fi
# Absence of the real qualification archive is a failure, never a skipped success.
compgen -G "$evidence/Escheator-Live-Qualification-*.zip" >/dev/null
