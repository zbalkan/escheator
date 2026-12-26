#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
# Audit visibility only: verify existing allow before adding auditallow.
ls -Z /home/fedora/.ssh/authorized_keys
test "$(stat -c %C /home/fedora/.ssh/authorized_keys | cut -d: -f3)" = ssh_home_t
sesearch -A -s sshd_t -t ssh_home_t -c file -p read /sys/fs/selinux/policy | grep '^allow '
printf '(auditallow sshd_t ssh_home_t (file (read)))\n' > escheator_ci_audit.cil
semodule -i escheator_ci_audit.cil
sesearch --auditallow -s sshd_t -t ssh_home_t -c file -p read /sys/fs/selinux/policy | grep '^auditallow '
test "$(getenforce)" = Enforcing
printf 'retention_period = "90d"\nsource_types = ["sshd_t"]\nmax_grants = 250000\ncheckpoint_seconds = 5\ngadget = "%s"\n' "$GADGET" > lab.toml
[[ "${SUDO_UID:-}" =~ ^[0-9]+$ ]]
[[ "${SUDO_GID:-}" =~ ^[0-9]+$ ]]
install -d -m 0700 -o "$SUDO_UID" -g "$SUDO_GID" evidence
date +%s > audit_fixture_start
