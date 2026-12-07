"""
Test for coi snapshot info - info with too many arguments fails.

Tests that:
1. Info with too many arguments fails
"""

import subprocess


def test_snapshot_info_too_many_args(coi_binary):
    """
    Test that info with too many arguments fails.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "info", "name1", "name2", "-c", "test-container"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0, "Info with too many args should fail"
