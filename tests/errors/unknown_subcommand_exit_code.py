"""
Test for coi <parent> <unknown-subcommand> - exit code.

Tests that:
1. An unknown subcommand of a parent command exits 2 (usage error)
"""

import subprocess

import pytest

from support.cli import DISPATCH_ONLY_PARENTS as PARENTS
from support.cli import EXIT_USAGE


@pytest.mark.parametrize("parent", PARENTS, ids=[p[-1] for p in PARENTS])
def test_unknown_subcommand_exits_usage(coi_binary, parent):
    """
    Flow:
    1. Run a parent command with an unknown subcommand
    2. Verify it exits 2 (usage), not 0
    """
    result = subprocess.run(
        [coi_binary, *parent, "bogus-subcommand"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == EXIT_USAGE, (
        f"coi {' '.join(parent)} bogus-subcommand should exit {EXIT_USAGE}, "
        f"got {result.returncode}. Output:\n{result.stderr}{result.stdout}"
    )
