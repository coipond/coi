"""
Test for coi snapshot delete - deleting all snapshots with --all and --force flags.

Tests that:
1. Deleting all snapshots with --all and --force flags
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_delete_all_with_force(coi_binary, cleanup_containers, workspace_dir):
    """
    Test deleting all snapshots with --all and --force flags.

    Flow:
    1. Launch a container
    2. Create multiple snapshots
    3. Delete all with --all --force
    4. Verify all snapshots are gone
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
    for name in ["snap1", "snap2", "snap3"]:
        result = subprocess.run(
            [coi_binary, "snapshot", "create", name, "-c", container_name],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"Snapshot {name} should succeed. stderr: {result.stderr}"

    # Verify all exist
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert "Total: 3 snapshots" in result.stdout, "Should have 3 snapshots before deletion"

    # === Phase 3: Delete all with --all --force ===
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", "--all", "-f", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Delete all should succeed. stderr: {result.stderr}"
    assert "Deleted snapshot 'snap1'" in result.stderr, "Should confirm snap1 deletion"
    assert "Deleted snapshot 'snap2'" in result.stderr, "Should confirm snap2 deletion"
    assert "Deleted snapshot 'snap3'" in result.stderr, "Should confirm snap3 deletion"

    # === Phase 4: Verify all snapshots are gone ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert "(none)" in result.stdout or "Total: 0 snapshots" in result.stdout, (
        "Should show empty list"
    )

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
