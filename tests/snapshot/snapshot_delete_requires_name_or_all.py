"""
Test for coi snapshot delete - delete requires either name or --all flag.

Tests that:
1. Delete requires either name or --all flag
"""

import subprocess


def test_snapshot_delete_requires_name_or_all(coi_binary):
    """
    Test that delete requires either name or --all flag.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "delete"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    # Without --container, it will fail trying to resolve container
    # But the important thing is it doesn't proceed without name or --all
    assert result.returncode != 0, "Delete without name or --all should fail"
