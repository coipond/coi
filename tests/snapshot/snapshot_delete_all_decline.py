"""
Test for coi snapshot delete - declining 'coi snapshot delete --all' deletes no snapshot.

Tests that:
1. Declining 'coi snapshot delete --all' deletes no snapshot
"""

import subprocess

from support.helpers import (
    calculate_container_name,
)


def test_snapshot_delete_all_decline(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that declining 'coi snapshot delete --all' deletes no snapshot.

    Flow:
    1. Launch a container and create two snapshots
    2. Run coi snapshot delete --all without --force and answer "n"
    3. Verify "Aborted" and that both snapshots still exist
    4. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshots = ("decline-one", "decline-two")

    # === Phase 1: Launch container and create two snapshots ===
    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"

    for snapshot_name in snapshots:
        result = subprocess.run(
            [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"

    # === Phase 2: Decline ===
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", "--all", "-c", container_name],
        input="n\n",
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Declined delete should exit 0. stderr: {result.stderr}"
    assert "Aborted" in result.stderr, f"Should report the abort. stderr:\n{result.stderr}"

    # === Phase 3: Both snapshots are still there ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    for snapshot_name in snapshots:
        assert snapshot_name in result.stdout, (
            f"Snapshot {snapshot_name} should survive. list:\n{result.stdout}"
        )

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
