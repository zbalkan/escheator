#!/usr/bin/env bash
# Solely for the fresh Fedora CI guest, not a production host.
set -euo pipefail
phase=${1:?prepare or qualify}
root="$PWD"
image=ghcr.io/inspektor-gadget/gadget/trace_selinux:v0.59.1
# This script only runs inside the isolated cloud guest.
test "$(hostname -s)" = escheator-ci
test "$(getenforce)" = Enforcing
case "$phase" in
prepare)
    dnf -y --setopt=install_weak_deps=False install python3 python3-pip python3-setools setools-console policycoreutils selinux-policy-targeted curl tar
    uname -r
    rpm -q python3 python3-setools selinux-policy-targeted
    test -r /sys/kernel/btf/vmlinux
    test -r /sys/kernel/tracing/events/avc/selinux_audited/id
    # An unmodified enforcing boot must expose the required permission map to the collector.
    test "$(cat /proc/sys/kernel/kptr_restrict)" != 2
    awk '$3=="secclass_map" && $1 !~ /^0+$/ {found=1} END{exit !found}' /proc/kallsyms
    findmnt -rn -t bpf,tracefs,debugfs || true
    # Verify the exact immutable upstream release asset digest before installing.
    tarball=ig-linux-amd64-v0.59.1.tar.gz
    curl --fail --location --retry 3 --connect-timeout 20 --max-time 180 --proto '=https' --proto-redir '=https' \
        "https://github.com/inspektor-gadget/inspektor-gadget/releases/download/v0.59.1/$tarball" -o "$tarball"
    printf '%s  %s\n' 26a6f06f7725443c34154aafb90221f20992ed654f58935f0f6dd1d7d022d5b4 "$tarball" | sha256sum --check
    tar -xzf "$tarball" ig
    install -m 0755 ig /usr/local/bin/ig
    ig version
    ig image pull "$image" --auto-mount-filesystems=false
    ig image verify "$image" --auto-mount-filesystems=false
    digest=$(ig image inspect "$image" --extra-info=oci.digest -o json --auto-mount-filesystems=false)
    printf "Resolved gadget manifest: %s\n" "$digest"
    test "$digest" = sha256:f0e358222b55695eea65228d48d8a80f7e186cca96918bd058e89727a55ddfc3
    ig run "$image" --pull=never --auto-mount-filesystems=false --denials-only=false --collect-kstack=false --collect-ustack=false -o json --help
    python3 -m venv --system-site-packages .venv
    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python -c 'import duckdb,setools; print(duckdb.__version__,setools.__version__)'
    # Audit visibility only: verify this access is already allowed. No allow rule is added.
    ls -Z /home/fedora/.ssh/authorized_keys
    test "$(stat -c %C /home/fedora/.ssh/authorized_keys | cut -d: -f3)" = ssh_home_t
    sesearch -A -s sshd_t -t ssh_home_t -c file -p read /sys/fs/selinux/policy | grep '^allow '
    printf '(auditallow sshd_t ssh_home_t (file (read)))\n' > escheator_ci_audit.cil
    semodule -i escheator_ci_audit.cil
    sesearch --auditallow -s sshd_t -t ssh_home_t -c file -p read /sys/fs/selinux/policy | grep '^auditallow '
    test "$(getenforce)" = Enforcing
    printf 'retention_period = "90d"\nsource_types = ["sshd_t"]\nmax_grants = 250000\ncheckpoint_seconds = 5\ngadget = "%s"\n' "$image" > lab.toml
    mkdir -p evidence
    ;;
qualify)
    test -f lab.toml
    test -d evidence
    # Run as root only inside the disposable guest. The app itself remains report-only.
    set +e
    .venv/bin/python qualify_live.py --config lab.toml --output-dir evidence --timeout-seconds 180
    rc=$?
    set -e
    # Print bounded qualification results so CI failures are diagnosable without downloading the archive.
    .venv/bin/python -c 'import json,pathlib,zipfile; p=next(pathlib.Path("evidence").glob("Escheator-Live-Qualification-*.zip")); z=zipfile.ZipFile(p); d=json.loads(z.read("qualification.json")); print(json.dumps({"result":d["result"],"phases":[{k:p.get(k) for k in ("phase","trigger","elapsed_seconds","error_type","error_detail")} for p in d["phases"]]},sort_keys=True))'
    exit "$rc"
    ;;
*) exit 2;;
esac
