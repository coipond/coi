"""
Test for coi snapshot - invalid subcommand shows help (Cobra default behavior).

Tests that:
1. Invalid subcommand shows help (Cobra default behavior)
"""

import subprocess


def test_snapshot_invalid_subcommand(coi_binary):
    """
    Test that invalid subcommand shows help (Cobra default behavior).
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "invalid-command"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    # Cobra shows help for invalid subcommands
    assert result.returncode == 0, "Cobra shows help for invalid subcommand"
    assert "Available Commands:" in result.stdout, "Should show available commands in help"
