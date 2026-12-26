#!/usr/bin/env bash
# All guest stages are guarded and run only in the disposable enforcing VM.
set -Eeuo pipefail
umask 077
trap 'rc=$?; printf "GUEST ERROR %s:%s (exit %s)\n" "${BASH_SOURCE[0]}" "$LINENO" "$rc" >&2' ERR
test "$(hostname -s)" = escheator-ci
test "$(getenforce)" = Enforcing
GADGET=ghcr.io/inspektor-gadget/gadget/trace_selinux:v0.59.1
GADGET_DIGEST=sha256:f0e358222b55695eea65228d48d8a80f7e186cca96918bd058e89727a55ddfc3
