"""
Test for coi -<unknown-short> - exit code.

Tests that:
1. An unknown shorthand flag at the root exits 2 (usage)
2. An unknown shorthand flag on a subcommand exits 2 (usage)
"""

import subprocess

import pytest

from support.cli import EXIT_USAGE


@pytest.mark.parametrize(
    "args",
    [
        ["-x"],
        ["list", "-Z"],
    ],
    ids=["root", "subcommand"],
)
def test_unknown_shorthand_flag_exits_usage(coi_binary, args):
    """
    Flow:
    1. Run coi with an unknown short flag
    2. Verify it exits 2 (usage), not 1
    """
    result = subprocess.run(
        [coi_binary, *args],
        capture_output=True,
        text=True,
        timeout=10,
    )
    combined = result.stdout + result.stderr
    assert result.returncode == EXIT_USAGE, (
        f"coi {' '.join(args)} should exit {EXIT_USAGE}, got {result.returncode}. "
        f"Output:\n{combined}"
    )
    assert "unknown shorthand flag" in combined.lower(), (
        f"Should report an unknown shorthand flag. Got:\n{combined}"
    )
