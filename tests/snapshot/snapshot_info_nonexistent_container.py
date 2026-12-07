"""
Test for coi snapshot info - info fails for nonexistent container.

Tests that:
1. Info fails for nonexistent container
"""

import subprocess


def test_snapshot_info_nonexistent_container(coi_binary):
    """
    Test that info fails for nonexistent container.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "info", "test-snap", "-c", "nonexistent-container-xyz"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Should fail for nonexistent container"
    assert "not found" in result.stderr, "Should mention container not found"
