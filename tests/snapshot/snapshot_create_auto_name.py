"""
Test for coi snapshot create - creating a snapshot with auto-generated name.

Tests that:
1. Creating a snapshot with auto-generated name
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_create_auto_name(coi_binary, cleanup_containers, workspace_dir):
    """
    Test creating a snapshot with auto-generated name.

    Flow:
    1. Launch a container
    2. Create a snapshot without specifying name
    3. Verify snapshot was created with auto-generated name
    4. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)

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

    # === Phase 2: Create snapshot with auto-generated name ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"
    assert "Created snapshot" in result.stderr, "Should confirm snapshot creation"
    assert "snap-" in result.stderr, "Auto-generated name should start with snap-"

    # === Phase 3: Verify snapshot exists ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert "snap-" in result.stdout, "Auto-named snapshot should appear in list"
    assert "Total: 1 snapshot" in result.stdout, "Should show 1 snapshot"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
