"""
Test for scripts/check-e2e-argv.py - which runs count as a parse mismatch.

Tests that:
1. An unknown flag, a bad flag value, a missing flag value and a root
   positional report a mismatch
2. A validation exit 2 without a pattern (an invalid --format) reports one
3. A stub-incus failure, a documented status exit 2 (`health`) and a clean
   parse report none
"""

import pytest

USAGE_CASES = [
    (["shell", "--nope"], "unknown flag: --nope"),
    (["shell", "--slot", "x"], 'invalid argument "x" for'),
    (["shell", "--slot"], "flag needs an argument"),
    (["--resume", "abc"], 'unknown command "abc"'),
    (["attach", "1", "2"], "accepts at most 1 arg(s), received"),
    (["container", "exec", "x"], "requires at least"),
    (["container", "info", "--format", "xml", "x"], "invalid format"),
    (["kill", "1"], None),
    (["attach", "1", "--bash"], None),
    (["health"], None),
]


@pytest.mark.parametrize(
    "argv,fragment",
    USAGE_CASES,
    ids=[
        "unknown flag",
        "bad flag value",
        "missing flag value",
        "root positional",
        "too many args",
        "too few args",
        "invalid format",
        "stub failure",
        "parses",
        "health status exit",
    ],
)
def test_usage_errors_fail(e2e_argv, coi_binary, argv_sandbox, argv, fragment):
    """
    Test each run against its expected mismatch message.

    Flow:
    1. Run the argv through parse_mismatch
    2. Verify the message holds the fragment, or that there is no message
    """
    env, cwd = argv_sandbox

    mismatch = e2e_argv.parse_mismatch(coi_binary, argv, env, cwd)

    if fragment is None:
        assert mismatch is None
    else:
        assert mismatch is not None
        assert fragment in mismatch
