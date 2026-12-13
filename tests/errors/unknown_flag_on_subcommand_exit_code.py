"""
Test for coi <command> --unknown-flag - exit code.

Tests that:
1. An unknown flag on a subcommand exits 2 (usage error)
"""

import subprocess

import pytest

from support.cli import EXIT_USAGE

CASES = [
    ["build", "--bogus"],
    ["list", "--bogus"],
    ["run", "--bogus"],
    ["image", "list", "--bogus"],
]


@pytest.mark.parametrize("args", CASES, ids=[" ".join(c) for c in CASES])
def test_unknown_flag_on_subcommand_exits_usage(coi_binary, args):
    """
    Flow:
    1. Run a subcommand with an unknown flag
    2. Verify it exits 2 (usage), not the generic 1
    """
    result = subprocess.run(
        [coi_binary, *args],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == EXIT_USAGE, (
        f"coi {' '.join(args)} should exit {EXIT_USAGE}, got {result.returncode}. "
        f"Output:\n{result.stderr}{result.stdout}"
    )
