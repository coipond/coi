"""
Test for coi snapshot list - snapshot list subcommand help.

Tests that:
1. Snapshot list subcommand help
"""

import subprocess


def test_snapshot_list_help(coi_binary):
    """Test snapshot list subcommand help."""
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0, f"Help should succeed. stderr: {result.stderr}"

    # Check for key flags
    assert "--container" in result.stdout or "-c" in result.stdout
    assert "--format" in result.stdout
    assert "--all" in result.stdout
