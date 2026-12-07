"""
Test for coi snapshot delete - delete --all when there are no snapshots.

Tests that:
1. Delete --all when there are no snapshots
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_delete_all_empty(coi_binary, cleanup_containers, workspace_dir):
    """
    Test delete --all when there are no snapshots.

    Flow:
    1. Launch a container
    2. Try to delete all (without creating any)
    3. Verify appropriate message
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

    # === Phase 2: Delete all (no snapshots exist) ===
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", "--all", "-f", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, (
        f"Delete all should succeed even with no snapshots. stderr: {result.stderr}"
    )
    assert "No snapshots to delete" in result.stderr, "Should indicate no snapshots"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
