"""
Test for coi snapshot - main snapshot command help.

Tests that:
1. Main snapshot command help
"""

import subprocess


def test_snapshot_help(coi_binary):
    """Test main snapshot command help."""
    result = subprocess.run(
        [coi_binary, "snapshot", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0, f"Help should succeed. stderr: {result.stderr}"

    # Check for key elements in help output
    assert "Manage Incus container snapshots" in result.stdout
    assert "create" in result.stdout
    assert "list" in result.stdout
    assert "restore" in result.stdout
    assert "delete" in result.stdout
    assert "info" in result.stdout
