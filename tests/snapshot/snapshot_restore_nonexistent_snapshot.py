"""
Test for coi snapshot restore - restoring nonexistent snapshot fails.

Tests that:
1. Restoring nonexistent snapshot fails
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_restore_nonexistent_snapshot(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that restoring nonexistent snapshot fails.

    Flow:
    1. Launch a container
    2. Stop container
    3. Try to restore nonexistent snapshot
    4. Verify error message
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

    # === Phase 2: Stop container ===
    result = subprocess.run(
        [coi_binary, "container", "stop", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Container stop should succeed. stderr: {result.stderr}"

    # === Phase 3: Try to restore nonexistent snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "restore", "nonexistent-snapshot", "-c", container_name, "-f"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Restore should fail for nonexistent snapshot"
    assert "not found" in result.stderr, "Should mention snapshot not found"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
