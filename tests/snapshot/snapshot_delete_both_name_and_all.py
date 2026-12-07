"""
Test for coi snapshot delete - delete with both name and --all is valid (--all takes precedence).

Tests that:
1. Delete with both name and --all is valid (--all takes precedence)
"""

import subprocess


def test_snapshot_delete_both_name_and_all(coi_binary):
    """
    Test that delete with both name and --all is valid (--all takes precedence).

    This is actually allowed - when --all is specified, any positional name is ignored.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", "some-name", "--all", "-c", "nonexistent"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    # Will fail because container doesn't exist
    assert result.returncode != 0, "Should fail for nonexistent container"
    assert "not found" in result.stderr, "Should fail with container not found error"
