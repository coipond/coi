"""
Test for scripts/check-e2e-argv.py - parse-error patterns fire on placeholders.

Tests that:
1. Each PARSE_ERRORS pattern still fails an argv flagged as holding a
   placeholder value, where the bare exit-2 rule is suppressed
"""

import pytest

PATTERN_CASES = [
    (["nonexistent-command"], 'unknown command "nonexistent-command"'),
    (["list", "--bogus-flag"], "unknown flag: --bogus-flag"),
    (["list", "-Z"], "unknown shorthand flag: 'Z'"),
    (["list", "--format"], "flag needs an argument"),
    (["snapshot", "info", "a", "b"], "accepts 1 arg(s), received 2"),
    (["hosts", "add", "a"], "requires at least 3 arg(s)"),
]


@pytest.mark.parametrize("argv,fragment", PATTERN_CASES, ids=[c[1] for c in PATTERN_CASES])
def test_patterns_on_placeholder(e2e_argv, coi_binary, argv_sandbox, argv, fragment):
    """
    Test that a parse error is caught even with a placeholder in the argv.

    Flow:
    1. Run each argv through parse_mismatch with placeholder=True
    2. Verify the mismatch message quotes the parse error
    """
    env, cwd = argv_sandbox

    mismatch = e2e_argv.parse_mismatch(coi_binary, argv, env, cwd, placeholder=True)

    assert mismatch is not None
    assert fragment in mismatch
