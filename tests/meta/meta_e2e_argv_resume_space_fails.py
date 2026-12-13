"""
Test for scripts/check-e2e-argv.py - the `--resume <id>` flag-binding trap.

Tests that:
1. `shell --resume <id>` fails the check: the id binds to no flag and coi
   resolves it as a workspace alias
2. `shell --resume=<id>` parses
"""


def test_resume_space_binds_to_alias(e2e_argv, coi_binary, argv_sandbox):
    """
    Test that a spaced `--resume` value is caught and an `=` value passes.

    Flow:
    1. Verify `--resume abc` reports the alias miss
    2. Verify `--resume=abc` gives no mismatch
    """
    env, cwd = argv_sandbox

    mismatch = e2e_argv.parse_mismatch(coi_binary, ["shell", "--resume", "abc"], env, cwd)

    assert mismatch is not None
    assert 'alias "abc" not found' in mismatch
    assert e2e_argv.parse_mismatch(coi_binary, ["shell", "--resume=abc"], env, cwd) is None
