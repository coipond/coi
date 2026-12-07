"""
Test for coi snapshot create - snapshot create subcommand help.

Tests that:
1. Snapshot create subcommand help
"""

import subprocess


def test_snapshot_create_help(coi_binary):
    """Test snapshot create subcommand help."""
    result = subprocess.run(
        [coi_binary, "snapshot", "create", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0, f"Help should succeed. stderr: {result.stderr}"

    # Check for key flags
    assert "--container" in result.stdout or "-c" in result.stdout
    assert "--stateful" in result.stdout
    assert "auto-generated name" in result.stdout.lower() or "auto-named" in result.stdout.lower()
