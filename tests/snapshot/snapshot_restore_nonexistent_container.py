"""
Test for coi snapshot restore - restore fails for nonexistent container.

Tests that:
1. Restore fails for nonexistent container
"""

import subprocess


def test_snapshot_restore_nonexistent_container(coi_binary):
    """
    Test that restore fails for nonexistent container.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "restore", "test-snap", "-c", "nonexistent-container-xyz", "-f"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Should fail for nonexistent container"
    assert "not found" in result.stderr, "Should mention container not found"
