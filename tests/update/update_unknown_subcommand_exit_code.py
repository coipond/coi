"""
Test for coi update <unknown-subcommand> - exit code.

Tests that:
1. A stray positional after `coi update` exits 2 (usage)
2. It reports an unknown command and does not run the update
"""

import subprocess

from support.cli import EXIT_USAGE


def test_update_unknown_subcommand_exits_usage(coi_binary):
    """
    Flow:
    1. Run `coi update bogus-subcommand`
    2. Verify it exits 2 (usage) and does not panic
    """
    result = subprocess.run(
        [coi_binary, "update", "bogus-subcommand"],
        capture_output=True,
        text=True,
        timeout=30,
    )

    combined = result.stdout + result.stderr
    assert result.returncode == EXIT_USAGE, (
        f"coi update bogus-subcommand should exit {EXIT_USAGE}, got "
        f"{result.returncode}. Output:\n{combined}"
    )
    assert "unknown command" in combined.lower(), (
        f"Should report an unknown command. Got:\n{combined}"
    )
    assert "panic" not in combined.lower() and "goroutine" not in combined, (
        f"coi update must reject a stray arg, not panic on it:\n{combined}"
    )
