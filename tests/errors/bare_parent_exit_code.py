"""
Test for coi <parent> (no subcommand) - exit code.

Tests that:
1. A parent command run bare still prints help and exits 0
"""

import subprocess

import pytest

from support.cli import DISPATCH_ONLY_PARENTS as PARENTS


@pytest.mark.parametrize("parent", PARENTS, ids=[p[-1] for p in PARENTS])
def test_bare_parent_prints_help_exits_zero(coi_binary, parent):
    """
    Flow:
    1. Run a parent command with no subcommand
    2. Verify it still prints help and exits 0
    """
    result = subprocess.run(
        [coi_binary, *parent],
        capture_output=True,
        text=True,
        timeout=10,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 0, (
        f"coi {' '.join(parent)} should exit 0 (help), got {result.returncode}. Output:\n{output}"
    )
    assert "Usage:" in output, f"bare parent should print usage. Got:\n{output}"
