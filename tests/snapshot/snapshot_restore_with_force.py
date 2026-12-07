"""
Test for coi snapshot restore - successful restore with --force flag (skip confirmation).

Tests that:
1. Successful restore with --force flag (skip confirmation)
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_restore_with_force(coi_binary, cleanup_containers, workspace_dir):
    """
    Test successful restore with --force flag (skip confirmation).

    Flow:
    1. Launch a container
    2. Create a snapshot
    3. Create a file in container
    4. Stop container
    5. Restore from snapshot with --force
    6. Verify restore succeeded
    7. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "force-restore-test"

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

    # === Phase 3: Create a file after snapshot ===
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "touch", "/tmp/after-snapshot.txt"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Creating file should succeed. stderr: {result.stderr}"

    # Verify file exists
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "ls", "/tmp/after-snapshot.txt"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "File should exist before restore"

    # === Phase 4: Stop container ===
    result = subprocess.run(
        [coi_binary, "container", "stop", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Container stop should succeed. stderr: {result.stderr}"

    # === Phase 5: Restore from snapshot with --force ===
    result = subprocess.run(
        [coi_binary, "snapshot", "restore", snapshot_name, "-c", container_name, "-f"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Restore should succeed. stderr: {result.stderr}"
    assert "Restored container" in result.stderr, "Should confirm restore"

    # === Phase 6: Start container and verify file is gone ===
    result = subprocess.run(
        [coi_binary, "container", "start", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Container start should succeed. stderr: {result.stderr}"
    assert wait_for_container_started(coi_binary, container_name), (
        f"Container {container_name} should start"
    )

    # File should not exist after restore (was created after snapshot)
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "ls", "/tmp/after-snapshot.txt"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "File should not exist after restore"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
