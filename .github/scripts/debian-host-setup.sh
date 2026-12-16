#!/usr/bin/env bash
# debian-host-setup.sh: set up the Debian VM of a Debian integration lane.
# Runs in the VM as root (see debian-host-vm.sh). It mirrors what the native
# lanes get on the runner: setup-incus (Incus, preseed, subuid, forwarding),
# the nft sudoers rule, the coi binary's file capabilities, the open-mode Coi
# config, the Python test dependencies and the cached images. Anything else is
# left as Debian ships it: that is what the lane tests.
#
# Usage: debian-host-setup.sh <user> <uid> <gid> <workspace> <incus channel>
# Env:   NO_SUDOERS=true skips the nft sudoers rule; FILE_CAPS adds file
#        capabilities to the coi binary.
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

echo "=== test user $USER_NAME ($USER_UID:$USER_GID) ==="
getent group "$USER_GID" >/dev/null || groupadd -g "$USER_GID" "$USER_NAME"
useradd -m -u "$USER_UID" -g "$USER_GID" -s /bin/bash "$USER_NAME"
# GitHub runners give the runner user passwordless sudo for everything.
echo "$USER_NAME ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/90-ci-user
chmod 0440 /etc/sudoers.d/90-ci-user
usermod -aG incus-admin,systemd-journal,adm "$USER_NAME"

echo "=== subuid/subgid (raw.idmap tests) ==="
echo "root:$USER_UID:1" >>/etc/subuid
echo "root:$USER_GID:1" >>/etc/subgid
grep -q '^root:1000000:' /etc/subuid || echo 'root:1000000:1000000000' >>/etc/subuid
grep -q '^root:1000000:' /etc/subgid || echo 'root:1000000:1000000000' >>/etc/subgid
systemctl restart incus.socket incus.service || systemctl restart incus || true
sleep 5

echo "=== incus admin init (the runner's preseed) ==="
incus admin init --preseed <<'PRESEED'
config:
  images.compression_algorithm: none
networks:
- config:
    ipv4.address: 10.47.62.1/24
    ipv4.nat: "true"
    ipv6.address: none
  name: incusbr0
  type: bridge
storage_pools:
- config:
    size: 25GiB
  name: default
  driver: btrfs
profiles:
- config: {}
  devices:
    eth0:
      name: eth0
      network: incusbr0
      type: nic
    root:
      path: /
      pool: default
      type: disk
  name: default
PRESEED
chmod 666 /var/lib/incus/unix.socket

echo "=== forwarding ==="
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
iptables -P FORWARD ACCEPT

echo "=== checkout at $WORKSPACE ==="
mkdir -p "$WORKSPACE"
tar -C "$WORKSPACE" -xf /var/tmp/coi-src.tar
rm -f /var/tmp/coi-src.tar
chown -R "$USER_UID:$USER_GID" "/home/$USER_NAME"

if [ "${NO_SUDOERS:-}" = "true" ]; then
    echo "no-sudoers lane: skipping /etc/sudoers.d/coi-nft"
else
    bash "$WORKSPACE/scripts/install-sudoers-dropin.sh" "#$USER_UID ALL=(ALL) NOPASSWD: /usr/sbin/nft *" /etc/sudoers.d/coi-nft
fi

setcap "cap_linux_immutable${FILE_CAPS:+,$FILE_CAPS}=ep" "$WORKSPACE/coi"
getcap "$WORKSPACE/coi"

chmod a+r /var/tmp/coi-image.tar /var/tmp/ubuntu-base-image.tar.gz 2>/dev/null || true

echo "=== Coi config, Python venv and images, as $USER_NAME ==="
# A login shell, as the tests get: PATH is Debian's, without sbin.
su - "$USER_NAME" -c "set -euo pipefail
echo \"PATH=\$PATH\"
mkdir -p ~/.coi
printf '[network]\nmode = \"open\"\n' > ~/.coi/config.toml
python3 -m venv ~/venv
~/venv/bin/pip install -q --upgrade pip
~/venv/bin/pip install -q -r '$WORKSPACE/tests/support/requirements.txt'
if [ -f /var/tmp/coi-image.tar ]; then incus image import /var/tmp/coi-image.tar --alias coi-default; fi
if [ -f /var/tmp/ubuntu-base-image.tar.gz ]; then incus image import /var/tmp/ubuntu-base-image.tar.gz --alias coi-ubuntu-24.04; fi
'$WORKSPACE/coi' version
'$WORKSPACE/coi' image list"
rm -f /var/tmp/coi-image.tar /var/tmp/ubuntu-base-image.tar.gz
