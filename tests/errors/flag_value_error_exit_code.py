"""
Test for coi --flag <bad-value> - exit code.

Tests that:
1. A flag with a wrong-typed value exits 1 (generic), not 2
2. A flag missing its value exits 1 (generic), not 2
"""

import subprocess

import pytest

EXIT_GENERIC = 1


@pytest.mark.parametrize(
    "args",
    [
        ["--slot", "abc"],
        ["list", "--format"],
    ],
    ids=["wrong-type", "missing-value"],
)
def test_flag_value_error_exits_generic(coi_binary, args):
    """
    Flow:
    1. Run coi with a flag whose value is wrong or missing
    2. Verify it exits 1 (generic), not 2 (usage)
    """
    result = subprocess.run(
        [coi_binary, *args],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == EXIT_GENERIC, (
        f"coi {' '.join(args)} should exit {EXIT_GENERIC} (bad value, not bad "
        f"flag name), got {result.returncode}. "
        f"Output:\n{result.stderr}{result.stdout}"
    )
