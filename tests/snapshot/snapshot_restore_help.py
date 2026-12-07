"""
Test for coi snapshot restore - snapshot restore subcommand help.

Tests that:
1. Snapshot restore subcommand help
"""

import subprocess


def test_snapshot_restore_help(coi_binary):
    """Test snapshot restore subcommand help."""
    result = subprocess.run(
        [coi_binary, "snapshot", "restore", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0, f"Help should succeed. stderr: {result.stderr}"

    # Check for key flags and warnings
    assert "--container" in result.stdout or "-c" in result.stdout
    assert "--force" in result.stdout or "-f" in result.stdout
    assert "confirmation" in result.stdout.lower() or "stopped" in result.stdout.lower()
