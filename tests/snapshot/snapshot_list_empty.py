"""
Test for coi snapshot list - listing snapshots when there are none.

Tests that:
1. Listing snapshots when there are none
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_list_empty(coi_binary, cleanup_containers, workspace_dir):
    """
    Test listing snapshots when there are none.

    Flow:
    1. Launch a container
    2. List snapshots (without creating any)
    3. Verify empty list message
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

    # === Phase 2: List snapshots (should be empty) ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert "(none)" in result.stdout, "Should show (none) for empty list"
    assert "Total: 0 snapshots" in result.stdout, "Should show 0 snapshots"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
