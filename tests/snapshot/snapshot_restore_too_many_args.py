"""
Test for coi snapshot restore - restore with too many arguments fails.

Tests that:
1. Restore with too many arguments fails
"""

import subprocess


def test_snapshot_restore_too_many_args(coi_binary):
    """
    Test that restore with too many arguments fails.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "restore", "name1", "name2", "-c", "test-container"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0, "Restore with too many args should fail"
