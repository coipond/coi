"""
Test for coi snapshot restore - restore requires snapshot name.

Tests that:
1. Restore requires snapshot name
"""

import subprocess


def test_snapshot_restore_requires_name(coi_binary):
    """
    Test that restore requires snapshot name.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "restore"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0, "Restore without name should fail"
    assert "accepts 1 arg" in result.stderr or "required" in result.stderr.lower(), (
        "Should indicate argument required"
    )
