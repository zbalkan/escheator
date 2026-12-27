#!/usr/bin/env bash
source "$(dirname "$0")/vm-common.sh"
log_step 04-decision-coverage
vm_running
scpvm experiments/decision-coverage/guest.sh fedora@127.0.0.1:escheator-ci/guest/e02.sh
scpvm experiments/decision-coverage/workload.c fedora@127.0.0.1:escheator-ci/guest/e02-workload.c
sshvm 'cd ~/escheator-ci && timeout 600 sudo bash guest/e02.sh'
finish_step 04-decision-coverage
