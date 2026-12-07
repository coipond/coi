"""
Test for coi snapshot info - info fails for nonexistent snapshot.

Tests that:
1. Info fails for nonexistent snapshot
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_info_nonexistent_snapshot(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that info fails for nonexistent snapshot.

    Flow:
    1. Launch a container
    2. Try to get info for nonexistent snapshot
    3. Verify error message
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

    # === Phase 2: Try to get info for nonexistent snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "info", "nonexistent-snapshot", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Info should fail for nonexistent snapshot"
    assert "not found" in result.stderr, "Should mention snapshot not found"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
