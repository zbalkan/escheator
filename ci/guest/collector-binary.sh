#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
tarball=ig-linux-amd64-v0.59.1.tar.gz
curl --fail --location --retry 3 --connect-timeout 20 --max-time 180 --proto '=https' --proto-redir '=https' \
    "https://github.com/inspektor-gadget/inspektor-gadget/releases/download/v0.59.1/$tarball" -o "$tarball"
printf '%s  %s\n' 26a6f06f7725443c34154aafb90221f20992ed654f58935f0f6dd1d7d022d5b4 "$tarball" | sha256sum --check
tar -xzf "$tarball" ig
install -m 0755 ig /usr/local/bin/ig
ig version
