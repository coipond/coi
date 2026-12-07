"""
Test for coi snapshot restore - restore fails when container is running.

Tests that:
1. Restore fails when container is running
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_restore_requires_stopped_container(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that restore fails when container is running.

    Flow:
    1. Launch a container (running)
    2. Create a snapshot
    3. Try to restore while running
    4. Verify error about stopping container
    5. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "restore-test"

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

    # === Phase 3: Try to restore while running ===
    result = subprocess.run(
        [coi_binary, "snapshot", "restore", snapshot_name, "-c", container_name, "-f"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Restore should fail when container is running"
    assert "must be stopped" in result.stderr, "Should mention container must be stopped"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
