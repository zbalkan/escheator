#!/usr/bin/env bash
source "$(dirname "$0")/vm-common.sh"
log_step 04-preexisting-authorisation
vm_running
scpvm experiments/preexisting-authorisation/guest.sh fedora@127.0.0.1:escheator-ci/guest/e04.sh
scpvm experiments/preexisting-authorisation/workload.c fedora@127.0.0.1:escheator-ci/guest/e04-workload.c
sshvm 'cd ~/escheator-ci && timeout 600 sudo bash guest/e04.sh'
finish_step 04-preexisting-authorisation
