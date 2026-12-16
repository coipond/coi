#!/usr/bin/env bash
# on-test-host.sh: run a bash command on an integration lane's test host, in
# the checkout: on the runner itself, or, when COI_TEST_VM names a VM (the
# Debian lanes, see debian-host-vm.sh), in that VM as the test user through a
# login shell, so the command gets the distribution's PATH and environment.
# Variables named in FORWARD_ENV (space-separated) are passed on.
#
# Usage: FORWARD_ENV="A B" on-test-host.sh '<bash command>'
set -euo pipefail

cmd="${1:?usage: on-test-host.sh '<bash command>'}"
if [ -z "${COI_TEST_VM:-}" ]; then
    exec bash -c "$cmd"
fi

prefix="set -euo pipefail; cd $(printf '%q' "$GITHUB_WORKSPACE"); export PATH=\"\$HOME/venv/bin:\$PATH\";"
for name in ${FORWARD_ENV:-}; do
    prefix+=" export $name=$(printf '%q' "${!name-}");"
done
exec incus exec "$COI_TEST_VM" -- su - "$(id -un)" -c "$prefix $cmd"
