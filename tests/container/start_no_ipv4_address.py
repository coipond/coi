"""
Test for coi container start - exits 7 when the container never gets an IPv4 address.

A lost DHCP exchange leaves a container running with no address. coi asks
eth0 for a new lease, restarts the container once, and then fails with exit
code 7 after logging the cause. A container whose eth0 is moved onto an
Incus network with DHCP disabled reproduces that state deterministically.

Tests that:
1. `coi container start` on a container with no DHCP to answer exits 7
2. The log shows the restart attempt and the guest's eth0 state
3. The container is left stopped, not running unisolated
"""

import subprocess

from support.foreign_isolation import incus
from support.helpers import (
    calculate_container_name,
    wait_for_incus_status,
    write_trusted_coi_config,
)

NODHCP_NET = "coi-e2e-nodhcp"


def _coi(coi_binary, env, *args):
    return subprocess.run(
        [coi_binary, "container", *args],
        capture_output=True,
        text=True,
        timeout=240,
        env=env,
    )


def test_start_no_ipv4_address(coi_binary, workspace_dir, cleanup_containers):
    """Start of a container with no DHCP answer exits 7 and stops it.

    Flow:
    1. Launch a coi container (open mode) on the normal network
    2. Stop it and move eth0 to a network without DHCP
    3. Start it: the renewal and the one restart cannot fix the missing
       lease, so coi exits 7 with the diagnostics in the log
    """
    container_name = calculate_container_name(workspace_dir, 1)
    env = write_trusted_coi_config('[network]\nmode = "open"\n')

    # === Phase 1: Launch container on the normal network ===

    launched = _coi(coi_binary, env, "launch", "coi-default", container_name)
    assert launched.returncode == 0, f"launch should succeed. stderr: {launched.stderr}"

    # === Phase 2: Stop it and move eth0 to a network without DHCP ===

    stopped = _coi(coi_binary, env, "stop", container_name)
    assert stopped.returncode == 0, f"stop should succeed. stderr: {stopped.stderr}"

    incus(
        "network",
        "create",
        NODHCP_NET,
        "ipv4.address=10.251.99.1/24",
        "ipv4.nat=false",
        "ipv4.dhcp=false",
        "ipv6.address=none",
    )
    try:
        # coi's launch already overrode eth0 (the anti-spoofing keys), so the
        # network move is a plain set on the existing device.
        incus("config", "device", "set", container_name, "eth0", f"network={NODHCP_NET}")

        # === Phase 3: Start with no DHCP answer: exit 7, cause logged ===

        started = _coi(coi_binary, env, "start", container_name)
        assert started.returncode == 7, (
            f"start with no DHCP answer should exit 7, got {started.returncode}. stderr: {started.stderr}"
        )
        assert "restarting it once" in started.stderr, (
            f"the log should show the restart attempt. stderr: {started.stderr}"
        )
        assert "eth0 state:" in started.stderr, (
            f"the log should show the eth0 state. stderr: {started.stderr}"
        )
        assert wait_for_incus_status(container_name, "STOPPED", timeout=30) == "STOPPED", (
            "the container must not be left running without its isolation"
        )
    finally:
        # === Phase 4: Cleanup ===

        # The override keeps the temp network in use: drop it first, then
        # delete the network. The container itself goes via cleanup_containers.
        incus("config", "device", "remove", container_name, "eth0", check=False)
        incus("network", "delete", NODHCP_NET, check=False)
