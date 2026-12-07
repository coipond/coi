"""
Test for coi snapshot info - snapshot info subcommand help.

Tests that:
1. Snapshot info subcommand help
"""

import subprocess


def test_snapshot_info_help(coi_binary):
    """Test snapshot info subcommand help."""
    result = subprocess.run(
        [coi_binary, "snapshot", "info", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0, f"Help should succeed. stderr: {result.stderr}"

    # Check for key flags
    assert "--container" in result.stdout or "-c" in result.stdout
    assert "--format" in result.stdout
