"""
Test for coi container launch/start - eth0 anti-spoofing in restricted mode.

Restricted and allowlist mode enforce egress with saddr-keyed nft rules, which
in-container root bypasses from a second source IP unless eth0 carries the
anti-spoofing keys. Removing coi's eth0 override while the container is
stopped gives the state of a container that lacks them.

Tests that:
1. A restricted coi container launch sets the eth0 keys
2. With the override removed, coi container start sets them again before the
   start
"""

import os
import subprocess

from support.helpers import calculate_container_name, container_device_get

NIC_KEYS = ("security.ipv4_filtering", "security.mac_filtering", "security.port_isolation")


def _coi(coi_binary, env, *args):
    return subprocess.run(
        [coi_binary, "container", *args],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )


def test_launch_start_nic_security(coi_binary, workspace_dir, cleanup_containers):
    """Launch and start of a restricted coi container set the eth0 keys.

    Flow:
    1. Launch a coi container in restricted mode, check the keys
    2. Stop it and remove coi's eth0 override
    3. Start it, check the keys again
    """
    container_name = calculate_container_name(workspace_dir, 1)
    config_file = os.path.join(workspace_dir, "nic-security.toml")
    with open(config_file, "w") as f:
        f.write('[network]\nmode = "restricted"\n')
    env = os.environ.copy()
    env["COI_CONFIG"] = config_file

    # === Phase 1: Launch ===

    launched = _coi(coi_binary, env, "launch", "coi-default", container_name)
    assert launched.returncode == 0, f"launch should succeed. stderr: {launched.stderr}"
    for key in NIC_KEYS:
        val = container_device_get(container_name, "eth0", key)
        assert val == "true", f"eth0 {key} should be 'true' after the launch, got {val!r}"

    # === Phase 2: Stop and drop the keys ===

    stopped = _coi(coi_binary, env, "stop", container_name)
    assert stopped.returncode == 0, f"stop should succeed. stderr: {stopped.stderr}"
    removed = subprocess.run(
        ["incus", "config", "device", "remove", container_name, "eth0"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert removed.returncode == 0, f"could not remove the eth0 override: {removed.stderr}"
    assert container_device_get(container_name, "eth0", "security.ipv4_filtering") != "true", (
        "eth0 should have no anti-spoofing once the override is removed"
    )

    # === Phase 3: Start ===

    started = _coi(coi_binary, env, "start", container_name)
    assert started.returncode == 0, f"start should succeed. stderr: {started.stderr}"
    for key in NIC_KEYS:
        val = container_device_get(container_name, "eth0", key)
        assert val == "true", f"eth0 {key} should be 'true' after the start, got {val!r}"
