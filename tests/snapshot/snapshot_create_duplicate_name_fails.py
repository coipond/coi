"""
Test for coi snapshot create - creating a snapshot with duplicate name fails.

Tests that:
1. Creating a snapshot with duplicate name fails
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_create_duplicate_name_fails(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that creating a snapshot with duplicate name fails.

    Flow:
    1. Launch a container
    2. Create a snapshot with specific name
    3. Try to create another snapshot with same name
    4. Verify error message
    5. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "duplicate-test"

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

    # === Phase 2: Create first snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"First snapshot should succeed. stderr: {result.stderr}"

    # === Phase 3: Try to create duplicate ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode != 0, "Duplicate snapshot should fail"
    assert "already exists" in result.stderr, "Should mention snapshot already exists"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
