#!/bin/sh
# plan_dry_run reaches stowage_vm_install: true when given (dry_run.tftest.hcl), false by default
# (root.tftest.hcl). Read from each run's verbose plan, as no assertion can name the install.
set -eu
cd "$(dirname "$0")/.."

install_dry_run() { # <test file> → the install's plan_dry_run in its plan, read inside its block alone (up to the next resource's `  # <address>` header)
  tofu test -no-color -verbose -filter="$1" 2>&1 \
    | awk '/stowage_vm_install" "vm"/ { in_install = 1; next }
           in_install && /^  # / { exit }
           in_install && /plan_dry_run/ { print $NF; exit }'
}

on=$(install_dry_run tests/dry_run.tftest.hcl)
off=$(install_dry_run tests/root.tftest.hcl)
[ "$on" = true ] || { echo "FAIL plan_dry_run = true gave the install \"$on\"" >&2; exit 1; }
[ "$off" = false ] || { echo "FAIL the default gave the install \"$off\"" >&2; exit 1; }
echo "ok   plan_dry_run reaches the install (true when given, false by default)"
