#!/usr/bin/env bash
# vm-test-host.sh: start the VM an integration lane on another distribution
# (debian-13, fedora-45) tests in.
#
# GitHub has no Debian or Fedora runners, so such a lane runs on an Ubuntu
# runner (already set up by setup-incus) and boots a KVM VM of the distribution
# with Incus there. The VM gets:
#   - Incus set up like the runner's, by .github/scripts/<distro>-host-packages.sh
#     (debian, fedora) followed by vm-host-setup.sh, run in the VM as root;
#   - a test user with the runner user's name, UID and GID, and the checkout
#     at the same path ($GITHUB_WORKSPACE), the coi binary included;
#   - the Coi image (and the Ubuntu base image, if the runner has one).
# The tests then run there through .github/scripts/on-test-host.sh, as the
# test user in a login shell, so they see the distribution's own environment:
# on Debian, a PATH without /usr/sbin and /sbin (#1370); on Fedora, SELinux
# and firewalld.
#
# Usage: vm-test-host.sh <vm name> <host: debian-13 | fedora-45> <incus channel>
# Env:   NO_SUDOERS, FILE_CAPS (passed to the setup script).
set -euo pipefail

VM="${1:?usage: vm-test-host.sh <vm name> <host> <incus channel>}"
HOST="${2:?usage: vm-test-host.sh <vm name> <host> <incus channel>}"
CHANNEL="${3:-stable}"
case "$HOST" in
    debian-13) IMAGE=images:debian/13/cloud ;;
    fedora-45) IMAGE=images:fedora/45/cloud ;;
    *)
        echo "FATAL: unknown test host $HOST"
        exit 1
        ;;
esac
SCRIPTS="$GITHUB_WORKSPACE/.github/scripts"
PACKAGES="$SCRIPTS/${HOST%%-*}-host-packages.sh"

if [ ! -e /dev/kvm ]; then
    echo "FATAL: /dev/kvm is missing: the $HOST VM cannot run"
    exit 1
fi

# The VM disk is a sparse file: put it on the filesystem with the most room.
vm_dir=/var/lib/coi-test-vm
if [ -d /mnt ] && [ "$(df --output=avail -B1G /mnt | tail -1)" -gt "$(df --output=avail -B1G /var/lib | tail -1)" ]; then
    vm_dir=/mnt/coi-test-vm
fi
sudo mkdir -p "$vm_dir"
df -h "$vm_dir"
incus storage create testvm dir source="$vm_dir"
# Its own bridge: the VM's Incus takes 10.47.62.1/24 for incusbr0, as the
# runner's does, and the two must not meet.
incus network create testvmbr0 ipv4.address=10.123.0.1/24 ipv4.nat=true ipv6.address=none

mem_gib=$(($(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 / 1024 - 3))
for attempt in 1 2 3; do
    if incus init "$IMAGE" "$VM" --vm --storage testvm --network testvmbr0 \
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
restarts=0
for _ in $(seq 1 120); do
    if incus exec "$VM" -- true 2>/dev/null; then
        break
    fi
    # The VM can stop while it boots: show why and start it again.
    if [ "$(incus list "^$VM\$" -c s -f csv)" = STOPPED ] && [ "$restarts" -lt 2 ]; then
        restarts=$((restarts + 1))
        echo "The VM stopped while booting (restart $restarts/2):"
        incus info "$VM" --show-log || true
        incus start "$VM" || true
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
    -- bash -s -- "$(id -un)" "$(id -u)" "$(id -g)" "$GITHUB_WORKSPACE" "$CHANNEL" \
    < <(cat "$PACKAGES" "$SCRIPTS/vm-host-setup.sh")
