"""
Test for coi snapshot create - create with too many arguments fails.

Tests that:
1. Create with too many arguments fails
"""

import subprocess


def test_snapshot_create_too_many_args(coi_binary):
    """
    Test that create with too many arguments fails.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "create", "name1", "name2", "-c", "test-container"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0, "Create with too many args should fail"
