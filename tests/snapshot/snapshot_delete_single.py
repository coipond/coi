"""
Test for coi snapshot delete - deleting a single snapshot.

Tests that:
1. Deleting a single snapshot
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_delete_single(coi_binary, cleanup_containers, workspace_dir):
    """
    Test deleting a single snapshot.

    Flow:
    1. Launch a container
    2. Create a snapshot
    3. Delete the snapshot
    4. Verify snapshot is gone
    5. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "delete-test"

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

    # === Phase 2: Create snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"

    # Verify snapshot exists
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert snapshot_name in result.stdout, "Snapshot should exist before deletion"

    # === Phase 3: Delete snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot delete should succeed. stderr: {result.stderr}"
    assert "Deleted snapshot" in result.stderr, "Should confirm deletion"

    # === Phase 4: Verify snapshot is gone ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert snapshot_name not in result.stdout, "Snapshot should be deleted"
    assert "(none)" in result.stdout or "Total: 0 snapshots" in result.stdout, (
        "Should show empty list"
    )

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
