"""
Test for coi snapshot info - info requires snapshot name.

Tests that:
1. Info requires snapshot name
"""

import subprocess


def test_snapshot_info_requires_name(coi_binary):
    """
    Test that info requires snapshot name.
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "info"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0, "Info without name should fail"
    assert "accepts 1 arg" in result.stderr or "required" in result.stderr.lower(), (
        "Should indicate argument required"
    )
