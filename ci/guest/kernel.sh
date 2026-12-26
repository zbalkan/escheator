#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
uname -r
for path in /sys/kernel/btf/vmlinux /sys/kernel/tracing/events/avc/selinux_audited/id; do
    printf 'Check readable %s\n' "$path"
    test -r "$path"
done
printf 'kptr_restrict='; cat /proc/sys/kernel/kptr_restrict
test "$(cat /proc/sys/kernel/kptr_restrict)" != 2
# Check existence without printing kernel addresses.
awk '$3=="secclass_map" && $1 !~ /^0+$/ {found=1} END{exit !found}' /proc/kallsyms
echo 'Permission symbol available'
findmnt -rn -t bpf,tracefs,debugfs
getenforce
