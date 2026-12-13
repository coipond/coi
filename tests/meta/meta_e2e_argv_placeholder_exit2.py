"""
Test for scripts/check-e2e-argv.py - exit 2 on placeholder values.

Tests that:
1. A bare exit 2 caused by a placeholder value is not a mismatch
2. The same exit 2 on an all-literal argv is a mismatch
"""

import pytest

EXIT2_CASES = [
    (["run", "--workspace", "1", "--prompt-file", "1"], True, None),
    (["run", "--workspace", "1", "--prompt-file", "1"], False, "failed to read"),
    (["container", "info", "--format", "xml", "x"], False, "invalid format"),
]


@pytest.mark.parametrize(
    "argv,placeholder,fragment",
    EXIT2_CASES,
    ids=["placeholder exit 2", "literal exit 2", "literal invalid format"],
)
def test_placeholder_exit2(e2e_argv, coi_binary, argv_sandbox, argv, placeholder, fragment):
    """
    Test the exit-2 rule against placeholder and literal argvs.

    Flow:
    1. Run each argv through parse_mismatch with its placeholder flag
    2. Verify the message holds the fragment, or that there is no message
    """
    env, cwd = argv_sandbox

    mismatch = e2e_argv.parse_mismatch(coi_binary, argv, env, cwd, placeholder)

    if fragment is None:
        assert mismatch is None
    else:
        assert mismatch is not None
        assert fragment in mismatch
