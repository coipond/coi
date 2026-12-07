"""
Test for coi snapshot delete - delete requires snapshot name or --all flag.

Tests that:
1. Delete requires snapshot name or --all flag
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_delete_missing_name_without_all(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that delete requires snapshot name or --all flag.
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

    # === Phase 2: Try to delete without name or --all ===
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Delete should fail without snapshot name or --all"
    assert "snapshot name required" in result.stderr or "--all" in result.stderr, (
        "Should indicate name or --all required"
    )

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
