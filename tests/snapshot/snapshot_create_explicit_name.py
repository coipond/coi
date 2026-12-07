"""
Test for coi snapshot create - creating a snapshot with explicit name.

Tests that:
1. Creating a snapshot with explicit name
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_create_explicit_name(coi_binary, cleanup_containers, workspace_dir):
    """
    Test creating a snapshot with explicit name.

    Flow:
    1. Launch a container
    2. Create a snapshot with specific name
    3. Verify snapshot was created with correct name
    4. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "test-checkpoint"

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

    # === Phase 2: Create snapshot with explicit name ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"
    assert f"Created snapshot '{snapshot_name}'" in result.stderr, (
        "Should confirm snapshot creation with name"
    )

    # === Phase 3: Verify snapshot exists ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert snapshot_name in result.stdout, "Named snapshot should appear in list"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
