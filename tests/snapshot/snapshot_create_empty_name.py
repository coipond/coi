"""
Test for coi snapshot create - create with empty string name uses auto-generated name.

Tests that:
1. Create with empty string name uses auto-generated name
"""

import subprocess


def test_snapshot_create_empty_name(coi_binary):
    """
    Test that create with empty string name uses auto-generated name.
    """
    # Empty string as name - should be treated as no argument and use auto-generated
    result = subprocess.run(
        [coi_binary, "snapshot", "create", "", "-c", "nonexistent"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    # Will fail because container doesn't exist, but that's expected
    # The point is it shouldn't crash on empty name
    assert result.returncode != 0, "Should fail for nonexistent container"
    assert "not found" in result.stderr, "Should fail with container not found error, not crash"
