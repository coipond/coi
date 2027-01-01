#!/usr/bin/env bash
# shellcheck disable=SC2034 # USER_*, WORKSPACE: used by vm-host-setup.sh, which runs next
# debian-host-packages.sh: install what a Debian lane's VM needs, Incus from
# Zabbly in the lane's channel included. Runs in the VM as root, followed by
# vm-host-setup.sh in the same bash (see vm-test-host.sh).
#
# Usage: debian-host-packages.sh <user> <uid> <gid> <workspace> <incus channel>
set -euo pipefail

USER_NAME="${1:?}"
USER_UID="${2:?}"
USER_GID="${3:?}"
WORKSPACE="${4:?}"
CHANNEL="${5:-stable}"
export DEBIAN_FRONTEND=noninteractive

# shellcheck disable=SC1091 # the VM's own release file
. /etc/os-release
echo "=== $PRETTY_NAME, kernel $(uname -r) ==="

apt_retry() {
    for attempt in 1 2 3; do
        if "$@"; then
            return 0
        fi
        echo "apt failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done
    return 1
}

echo "=== packages ==="
apt_retry apt-get update
# What the tests drive on the host. iptables is not in a minimal Debian, but
# the runner has it and the iptables fallback tests need it.
apt_retry apt-get install -y ca-certificates curl sudo git tmux jq btrfs-progs \
    nftables iptables python3-venv libcap2-bin acl attr procps psmisc lsof \
    openssh-client xz-utils

echo "=== Incus (Zabbly $CHANNEL) ==="
mkdir -p /etc/apt/keyrings
curl -fsSL --retry 3 --retry-delay 5 https://pkgs.zabbly.com/key.asc -o /etc/apt/keyrings/zabbly.asc
cat >/etc/apt/sources.list.d/zabbly-incus.sources <<SOURCES
Enabled: yes
Types: deb
URIs: https://pkgs.zabbly.com/incus/${CHANNEL}
Suites: ${VERSION_CODENAME}
Components: main
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/zabbly.asc
SOURCES
apt_retry apt-get update
apt_retry apt-get install -y incus
incus version || true
