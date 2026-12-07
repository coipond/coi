"""
Test for coi snapshot create - creating multiple snapshots.

Tests that:
1. Creating multiple snapshots
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_create_multiple(coi_binary, cleanup_containers, workspace_dir):
    """
    Test creating multiple snapshots.

    Flow:
    1. Launch a container
    2. Create multiple snapshots
    3. Verify all snapshots appear in list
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

    # === Phase 2: Create multiple snapshots ===
    for name in ["snap1", "snap2", "snap3"]:
        result = subprocess.run(
            [coi_binary, "snapshot", "create", name, "-c", container_name],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"Snapshot {name} should succeed. stderr: {result.stderr}"

    # === Phase 3: Verify all snapshots exist ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert "snap1" in result.stdout, "snap1 should appear in list"
    assert "snap2" in result.stdout, "snap2 should appear in list"
    assert "snap3" in result.stdout, "snap3 should appear in list"
    assert "Total: 3 snapshots" in result.stdout, "Should show 3 snapshots"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
