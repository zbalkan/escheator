#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
dnf -y --setopt=install_weak_deps=False install bpftrace gcc glibc-devel
rpm -q bpftrace
uname -r
test "$(getenforce)" = Enforcing
work="$(mktemp -d)"
worker=''
tracer=''
cleanup() {
    local rc=$?
    if [[ -n "$worker" ]]; then kill "$worker" 2>/dev/null || true; wait "$worker" 2>/dev/null || true; fi
    if [[ -n "$tracer" ]]; then kill "$tracer" 2>/dev/null || true; wait "$tracer" 2>/dev/null || true; fi
    if (( rc != 0 )); then
        for log in "$work"/worker.log "$work"/trace.log; do [[ ! -f "$log" ]] || cat "$log"; done
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cc -std=c11 -Wall -Wextra -Werror guest/e04-workload.c -o "$work/workload"
printf 'local fixture\n' > "$work/old"
cp "$work/old" "$work/control"
"$work/workload" "$work/old" "$work/control" "$work/gate" > "$work/worker.log" 2>&1 &
worker=$!
for i in {1..100}; do
    grep -Fxq E04_PREOPENED "$work/worker.log" && break
    kill -0 "$worker"
    sleep .05
done
grep -Fxq E04_PREOPENED "$work/worker.log"
printf 'E04_PREOPENED\n'
add_probe() {
    local hook="$1" key="$2"
    bpftrace -l "kprobe:$hook" | grep -Fx "kprobe:$hook"
    printf 'kprobe:%s /pid == %d && comm == "esch-e04-cal"/ { if (@seen_%s == 0) { @seen_%s = 1; printf("E04_WITNESS %s\\n"); } }\n' "$hook" "$worker" "$key" "$key" "$key" >> "$work/probe.bt"
    printf 'kprobe:%s /pid == %d && comm == "esch-e04-old"/ { @old_%s = count(); }\n' "$hook" "$worker" "$key" >> "$work/probe.bt"
    printf 'kprobe:%s /pid == %d && comm == "esch-e04-new"/ { @fresh_%s = count(); }\n' "$hook" "$worker" "$key" >> "$work/probe.bt"
}
add_probe selinux_inode_permission inode
add_probe avc_has_perm avc
add_probe selinux_file_permission file
printf 'END { clear(@seen_inode); clear(@seen_avc); clear(@seen_file); printf("E04_END\\n"); }\n' >> "$work/probe.bt"
timeout --signal=INT 90 bpftrace -q -B line -p "$worker" "$work/probe.bt" > "$work/trace.log" 2>&1 &
tracer=$!
witnessed() {
    grep -Fxq 'E04_WITNESS inode' "$work/trace.log" &&
    grep -Fxq 'E04_WITNESS avc' "$work/trace.log" &&
    grep -Fxq 'E04_WITNESS file' "$work/trace.log"
}
for i in {1..200}; do
    witnessed && break
    kill -0 "$tracer"
    kill -0 "$worker"
    sleep .1
done
witnessed
printf 'E04_ALL_WITNESSED\n'
touch "$work/gate"
printf 'E04_RELEASED\n'
wait "$worker"
worker=''
grep -Fx 'E04_WORKLOAD old_read=64 fresh_read=64' "$work/worker.log"
wait "$tracer"
tracer=''
cat "$work/trace.log"
test "$(getenforce)" = Enforcing
printf 'E04_ENFORCING\n'
