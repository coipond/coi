"""
Test for coi snapshot create - handling of potentially conflicting flags.

Tests that:
1. Handling of potentially conflicting flags
"""

import subprocess


def test_snapshot_conflicting_flags(coi_binary):
    """
    Test handling of potentially conflicting flags.
    """
    # Try to create stateful snapshot with invalid container
    result = subprocess.run(
        [coi_binary, "snapshot", "create", "test", "--stateful", "-c", "nonexistent"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0, "Should fail for nonexistent container"
    assert "not found" in result.stderr, "Should fail with container not found error"
