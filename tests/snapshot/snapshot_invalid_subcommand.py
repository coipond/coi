"""
Test for coi snapshot <invalid-subcommand> - exit code.

Tests that:
1. An unknown subcommand of `coi snapshot` exits 2 (usage)
2. It reports an unknown command
"""

import subprocess

from support.cli import EXIT_USAGE


def test_snapshot_invalid_subcommand(coi_binary):
    """
    Flow:
    1. Run `coi snapshot invalid-command`
    2. Verify it exits 2 (usage) with an unknown-command error
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "invalid-command"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    combined = result.stdout + result.stderr
    assert result.returncode == EXIT_USAGE, (
        f"coi snapshot invalid-command should exit {EXIT_USAGE} (usage), got "
        f"{result.returncode}. Output:\n{combined}"
    )
    assert "unknown command" in combined.lower(), (
        f"Should report an unknown command. Got:\n{combined}"
    )
