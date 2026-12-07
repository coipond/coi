"""
Test for coi snapshot delete - delete fails for nonexistent container.

Tests that:
1. Delete fails for nonexistent container
"""

import subprocess


def test_snapshot_delete_nonexistent_container(coi_binary):
    """
    Test that delete fails for nonexistent container.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", "test-snap", "-c", "nonexistent-container-xyz"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Should fail for nonexistent container"
    assert "not found" in result.stderr, "Should mention container not found"
