#!/usr/bin/env bash
# vm-host-setup.sh: the distribution-independent part of setting up the VM of
# an integration lane on another distribution (see vm-test-host.sh). It runs in
# the VM as root, after <distro>-host-packages.sh, in the same bash: the two
# files are sent as one script, so it gets the same arguments and functions.
# It mirrors what the native lanes get on the runner: setup-incus (preseed,
# subuid, forwarding), the nft sudoers rule, the coi binary's file
# capabilities, the open-mode Coi config, the Python test dependencies and the
# cached images. Anything else is left as the distribution ships it: that is
# what the lane tests.
#
# Expects USER_NAME, USER_UID, USER_GID, WORKSPACE from the packages script.
# Env: NO_SUDOERS=true skips the nft sudoers rule; FILE_CAPS adds file
#      capabilities to the coi binary.

echo "=== /tmp on disk ==="
# Debian 13 and Fedora mount /tmp as a tmpfs. pytest puts the workspaces there:
# their I/O would never reach a disk (the I/O monitoring tests measure it), and
# a rename from there to ~/.coi would cross devices.
systemctl mask tmp.mount
if mountpoint -q /tmp; then
    umount /tmp || umount -l /tmp
fi
chmod 1777 /tmp

echo "=== test user $USER_NAME ($USER_UID:$USER_GID) ==="
getent group "$USER_GID" >/dev/null || groupadd -g "$USER_GID" "$USER_NAME"
useradd -m -u "$USER_UID" -g "$USER_GID" -s /bin/bash "$USER_NAME"
# GitHub runners give the runner user passwordless sudo for everything.
echo "$USER_NAME ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/90-ci-user
chmod 0440 /etc/sudoers.d/90-ci-user
for group in incus-admin systemd-journal adm; do
    if getent group "$group" >/dev/null; then
        usermod -aG "$group" "$USER_NAME"
    fi
done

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
# Where the package's incus.socket listens: /var/lib/incus on Debian, elsewhere on Fedora.
socket="$(systemctl show -p Listen --value incus.socket | sed -n 's/ (Stream)$//p' | head -n 1)"
echo "Incus socket: $socket"
chmod 666 "$socket"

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
# A login shell, as the tests get: the distribution's own PATH (on Debian, no sbin).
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
