"""
Test for coi snapshot delete - snapshot delete subcommand help.

Tests that:
1. Snapshot delete subcommand help
"""

import subprocess


def test_snapshot_delete_help(coi_binary):
    """Test snapshot delete subcommand help."""
    result = subprocess.run(
        [coi_binary, "snapshot", "delete", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0, f"Help should succeed. stderr: {result.stderr}"

    # Check for key flags
    assert "--container" in result.stdout or "-c" in result.stdout
    assert "--force" in result.stdout or "-f" in result.stdout
    assert "--all" in result.stdout
