#!/usr/bin/env bash
# No policy changes, enforcement changes, kernel-address recording or raw data.
source "$(dirname "$0")/common.sh"
dnf -y --setopt=install_weak_deps=False install bpftrace gcc glibc-devel
rpm -q bpftrace
uname -r
test -r /sys/kernel/btf/vmlinux
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cc -std=c11 -Wall -Wextra -Werror guest/e02-workload.c -o "$work/workload"
printf 'local fixture\n' > "$work/object"
# Only aggregate call counts for the controlled child. Availability alone
# is not proof of successful attachment; bpftrace exit and counts are checked.
printf 'BEGIN { printf("E02_READY\\n"); }\nEND { printf("E02_END\\n"); }\n' > "$work/probe.bt"
add_probe() {
    local hook="$1" key="$2" required="$3" listing
    listing="$(bpftrace -l "kprobe:$hook")"
    if ! grep -Fxq "kprobe:$hook" <<< "$listing"; then
        printf 'E02_PROBE %s unavailable\n' "$key"
        [[ "$required" == optional ]] || exit 1
        return 0
    fi
    printf 'E02_PROBE %s selected\n' "$key"
    printf 'kprobe:%s /pid == cpid && comm == "escheator-e02a"/ { @cold_%s = count(); }\n' "$hook" "$key" >> "$work/probe.bt"
    printf 'kprobe:%s /pid == cpid && comm == "escheator-e02b"/ { @warm_%s = count(); }\n' "$hook" "$key" >> "$work/probe.bt"
}
add_probe selinux_inode_permission inode required
add_probe avc_has_perm avc required
add_probe avc_has_perm_noaudit noaudit optional
timeout 90 bpftrace -q -c "$work/workload $work/object" "$work/probe.bt"
test "$(getenforce)" = Enforcing
printf 'E02_ENFORCING\n'
