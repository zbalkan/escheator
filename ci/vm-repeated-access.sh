#!/usr/bin/env bash
source "$(dirname "$0")/vm-common.sh"
log_step 04-repeated-access
vm_running
scpvm experiments/repeated-access/guest.sh fedora@127.0.0.1:escheator-ci/guest/e03.sh
scpvm experiments/repeated-access/workload.c fedora@127.0.0.1:escheator-ci/guest/e03-workload.c
sshvm 'cd ~/escheator-ci && timeout 600 sudo bash guest/e03.sh'
finish_step 04-repeated-access
