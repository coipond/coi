"""
Test for coi snapshot list - listing snapshots in text format (default).

Tests that:
1. Listing snapshots in text format (default)
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_list_text_format(coi_binary, cleanup_containers, workspace_dir):
    """
    Test listing snapshots in text format (default).

    Flow:
    1. Launch a container
    2. Create a snapshot
    3. List snapshots in text format
    4. Verify output format
    5. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "test-snapshot"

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

    # === Phase 3: List snapshots in text format ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"

    # Verify text format output
    assert f"Snapshots for {container_name}:" in result.stdout, (
        "Should show container name in header"
    )
    assert "NAME" in result.stdout, "Should have NAME column header"
    assert "CREATED" in result.stdout, "Should have CREATED column header"
    assert "STATEFUL" in result.stdout, "Should have STATEFUL column header"
    assert snapshot_name in result.stdout, "Should list the snapshot"
    assert "Total: 1 snapshot" in result.stdout, "Should show total count"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
