#!/usr/bin/env bash
# debian-host-vm.sh: start the Debian VM a Debian integration lane tests in.
#
# GitHub has no Debian runners, so a Debian lane runs on an Ubuntu runner
# (already set up by setup-incus) and boots a Debian KVM VM with Incus there.
# The VM gets:
#   - Incus (Zabbly, the lane's channel) set up like the runner's:
#     .github/scripts/debian-host-setup.sh, which runs in the VM as root;
#   - a test user with the runner user's name, UID and GID, and the checkout
#     at the same path ($GITHUB_WORKSPACE), the coi binary included;
#   - the Coi image (and the Ubuntu base image, if the runner has one).
# The tests then run there through .github/scripts/on-test-host.sh, as the
# test user in a login shell, so they see the distribution's own environment:
# on Debian, a PATH without /usr/sbin and /sbin (#1370).
#
# Usage: debian-host-vm.sh <vm name> <incus channel>
# Env:   COI_DEBIAN_IMAGE (default images:debian/13/cloud), NO_SUDOERS,
#        FILE_CAPS (passed to the setup script).
set -euo pipefail

VM="${1:?usage: debian-host-vm.sh <vm name> <incus channel>}"
CHANNEL="${2:-stable}"
IMAGE="${COI_DEBIAN_IMAGE:-images:debian/13/cloud}"
SETUP="$GITHUB_WORKSPACE/.github/scripts/debian-host-setup.sh"

if [ ! -e /dev/kvm ]; then
    echo "FATAL: /dev/kvm is missing: the Debian VM cannot run"
    exit 1
fi

# The VM disk is a sparse file: put it on the filesystem with the most room.
vm_dir=/var/lib/coi-debian-vm
if [ -d /mnt ] && [ "$(df --output=avail -B1G /mnt | tail -1)" -gt "$(df --output=avail -B1G /var/lib | tail -1)" ]; then
    vm_dir=/mnt/coi-debian-vm
fi
sudo mkdir -p "$vm_dir"
df -h "$vm_dir"
incus storage create debianvm dir source="$vm_dir"
# Its own bridge: the VM's Incus takes 10.47.62.1/24 for incusbr0, as the
# runner's does, and the two must not meet.
incus network create debianbr0 ipv4.address=10.123.0.1/24 ipv4.nat=true ipv6.address=none

mem_gib=$(($(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 / 1024 - 3))
for attempt in 1 2 3; do
    if incus init "$IMAGE" "$VM" --vm --storage debianvm --network debianbr0 \
        -c limits.cpu="$(nproc)" -c limits.memory="${mem_gib}GiB" \
        -c security.secureboot=false -d root,size=60GiB; then
        break
    fi
    if [ "$attempt" -eq 3 ]; then
        echo "FATAL: could not create the VM from $IMAGE"
        exit 1
    fi
    echo "VM creation failed (attempt $attempt/3), retrying in 15s..."
    sleep 15
done
incus start "$VM"

echo "Waiting for the VM agent..."
for _ in $(seq 1 120); do
    if incus exec "$VM" -- true 2>/dev/null; then
        break
    fi
    sleep 2
done
incus exec "$VM" -- true
# Let boot (cloud-init's disk growth included) finish; degraded is fine.
incus exec "$VM" -- systemctl is-system-running --wait || true
incus exec "$VM" -- cloud-init status --wait >/dev/null 2>&1 || true
incus exec "$VM" -- df -h /

echo "Copying the checkout, coi binary included..."
tar -C "$GITHUB_WORKSPACE" -cf - . | incus exec "$VM" -- sh -c 'cat > /var/tmp/coi-src.tar'
if [ -f /tmp/coi-image.tar ]; then
    incus file push /tmp/coi-image.tar "$VM/var/tmp/coi-image.tar"
fi
if [ -f /tmp/ubuntu-base-image.tar.gz ]; then
    incus file push /tmp/ubuntu-base-image.tar.gz "$VM/var/tmp/ubuntu-base-image.tar.gz"
fi

incus exec "$VM" \
    --env NO_SUDOERS="${NO_SUDOERS:-}" --env FILE_CAPS="${FILE_CAPS:-}" \
    -- bash -s -- "$(id -un)" "$(id -u)" "$(id -g)" "$GITHUB_WORKSPACE" "$CHANNEL" <"$SETUP"
