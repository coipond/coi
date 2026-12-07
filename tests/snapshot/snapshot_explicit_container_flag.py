"""
Test for coi snapshot create - --container flag takes precedence.

Tests that:
1. --container flag takes precedence
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_explicit_container_flag(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that --container flag takes precedence.

    Flow:
    1. Launch a container
    2. Create snapshot with explicit --container flag
    3. Verify snapshot is created for specified container
    4. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "explicit-container-test"

    # === Phase 1: Launch container ===
    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
    assert wait_for_container_started(coi_binary, container_name), (
        f"Container {container_name} should start"
    )

    # === Phase 2: Create snapshot with explicit --container ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "--container", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"

    # === Phase 3: Verify snapshot exists ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert snapshot_name in result.stdout, "Snapshot should exist for specified container"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
