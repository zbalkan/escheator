#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
echo 'Pull exact reviewed Gadget release'
ig image pull "$GADGET" --auto-mount-filesystems=false
echo 'Verify local Gadget signature and resolved manifest'
ig image verify "$GADGET" --auto-mount-filesystems=false
digest=$(ig image inspect "$GADGET" --extra-info=oci.digest -o json --auto-mount-filesystems=false)
printf 'Resolved gadget manifest: %s\n' "$digest"
test "$digest" = "$GADGET_DIGEST"
echo 'Check exact local-only invocation in help mode'
ig run "$GADGET" --pull=never --auto-mount-filesystems=false --host=true --denials-only=false --collect-kstack=false --collect-ustack=false -o json --help
