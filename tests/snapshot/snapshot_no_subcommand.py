"""
Test for coi snapshot - snapshot command without subcommand shows help.

Tests that:
1. Snapshot command without subcommand shows help
"""

import subprocess


def test_snapshot_no_subcommand(coi_binary):
    """
    Test that snapshot command without subcommand shows help.
    """
    result = subprocess.run(
        [coi_binary, "snapshot"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    # Should show help, not fail
    assert result.returncode == 0, "snapshot without subcommand should show help"
    assert "Available Commands:" in result.stdout, "Should show available commands"
    assert "create" in result.stdout, "Should list create subcommand"
    assert "list" in result.stdout, "Should list list subcommand"
