"""
Test for coi snapshot list - listing all snapshots when no Coi containers exist.

Tests that:
1. Listing all snapshots when no Coi containers exist
"""

import subprocess


def test_snapshot_list_all_no_containers(coi_binary):
    """
    Test listing all snapshots when no Coi containers exist.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "--all"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    # Should succeed but show no containers
    assert result.returncode == 0, "List --all should succeed even with no containers"
