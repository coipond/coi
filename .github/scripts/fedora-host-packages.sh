#!/usr/bin/env bash
# shellcheck disable=SC2034 # USER_*, WORKSPACE: used by vm-host-setup.sh, which runs next
# fedora-host-packages.sh: install what a Fedora lane's VM needs. Runs in the
# VM as root, followed by vm-host-setup.sh in the same bash (see
# vm-test-host.sh).
#
# What sets Fedora apart for coi is kept as Fedora ships it: SELinux stays
# enforcing, Incus is Fedora's own package (so the lane ignores the Incus
# channel), and firewalld runs, as on Fedora Server and Workstation. The
# firewalld and NetworkManager settings are the ones a user gets from Incus's
# install docs (incusbr0 in the trusted zone) and from coi's install.sh (veths
# unmanaged by NetworkManager, #695).
#
# Usage: fedora-host-packages.sh <user> <uid> <gid> <workspace> <incus channel>
set -euo pipefail

USER_NAME="${1:?}"
USER_UID="${2:?}"
USER_GID="${3:?}"
WORKSPACE="${4:?}"

# shellcheck disable=SC1091 # the VM's own release file
. /etc/os-release
echo "=== $PRETTY_NAME, kernel $(uname -r), SELinux $(getenforce 2>/dev/null || echo absent) ==="

dnf_retry() {
    for attempt in 1 2 3; do
        if "$@"; then
            return 0
        fi
        echo "dnf failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done
    return 1
}

echo "=== packages, Incus (Fedora's) ==="
dnf_retry dnf install -y incus curl sudo git tmux jq btrfs-progs nftables \
    iptables-nft python3 libcap acl attr procps-ng psmisc lsof openssh-clients \
    xz firewalld NetworkManager
systemctl enable --now incus.socket incus.service
incus version || true

echo "=== firewalld, NetworkManager ==="
systemctl enable --now firewalld NetworkManager
firewall-cmd --permanent --zone=trusted --add-interface=incusbr0
firewall-cmd --reload
mkdir -p /etc/NetworkManager/conf.d
cat >/etc/NetworkManager/conf.d/99-coi-unmanaged.conf <<'NM'
[keyfile]
unmanaged-devices+=interface-name:veth*
NM
systemctl reload NetworkManager || true
firewall-cmd --state
