#!/usr/bin/env bash
# Disposable VM, aggregate counts for the controlled child only.
source "$(dirname "$0")/common.sh"
dnf -y --setopt=install_weak_deps=False install bpftrace gcc glibc-devel
rpm -q bpftrace
uname -r
test "$(getenforce)" = Enforcing
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cc -std=c11 -Wall -Wextra -Werror guest/e03-workload.c -o "$work/workload"
printf 'local fixture\n' > "$work/object"
printf 'BEGIN { printf("E03_READY\\n"); }\nEND { printf("E03_END\\n"); }\n' > "$work/probe.bt"
add_probe() {
    local hook="$1" key="$2" listing
    listing="$(bpftrace -l "kprobe:$hook")"
    if ! grep -Fxq "kprobe:$hook" <<< "$listing"; then
        printf 'E03_PROBE %s unavailable\n' "$key"
        exit 1
    fi
    printf 'E03_PROBE %s selected\n' "$key"
    printf 'kprobe:%s /pid == cpid && comm == "esch-e03-open"/ { @open_%s = count(); }\n' "$hook" "$key" >> "$work/probe.bt"
    printf 'kprobe:%s /pid == cpid && comm == "esch-e03-reuse"/ { @reuse_%s = count(); }\n' "$hook" "$key" >> "$work/probe.bt"
}
add_probe selinux_inode_permission inode
add_probe avc_has_perm avc
add_probe selinux_file_permission file
timeout 90 bpftrace -q -c "$work/workload $work/object" "$work/probe.bt"
test "$(getenforce)" = Enforcing
printf 'E03_ENFORCING\n'
