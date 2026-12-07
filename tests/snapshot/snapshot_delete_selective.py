"""
Test for coi snapshot delete - deleting one snapshot while keeping others.

Tests that:
1. Deleting one snapshot while keeping others
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_delete_selective(coi_binary, cleanup_containers, workspace_dir):
    """
    Test deleting one snapshot while keeping others.

    Flow:
    1. Launch a container
    2. Create multiple snapshots
    3. Delete one specific snapshot
    4. Verify only that snapshot is deleted
    5. Cleanup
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

    # === Phase 2: Create multiple snapshots ===
    for name in ["keep1", "delete-me", "keep2"]:
        result = subprocess.run(
            [coi_binary, "snapshot", "create", name, "-c", container_name],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"Snapshot {name} should succeed. stderr: {result.stderr}"

    # === Phase 3: Delete one specific snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", "delete-me", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot delete should succeed. stderr: {result.stderr}"

    # === Phase 4: Verify selective deletion ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert "keep1" in result.stdout, "keep1 should still exist"
    assert "keep2" in result.stdout, "keep2 should still exist"
    assert "delete-me" not in result.stdout, "delete-me should be deleted"
    assert "Total: 2 snapshots" in result.stdout, "Should have 2 remaining snapshots"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
