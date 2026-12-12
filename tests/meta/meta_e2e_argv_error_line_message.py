"""
Test for scripts/check-e2e-argv.py - the exit-2 message picks the error line.

Tests that:
1. When the output holds usage text and an Error: line, the message quotes
   the Error: line
"""


def test_error_line_message(e2e_argv, argv_sandbox, tmp_path):
    """
    Test the message of a bare exit-2 run.

    Flow:
    1. Run a fake coi that prints usage, then an Error: line, and exits 2
    2. Verify the mismatch message quotes the Error: line, not the usage
    """
    fake = tmp_path / "fake-coi"
    fake.write_text('#!/bin/sh\necho "Usage:"\necho "Error: boom"\nexit 2\n')
    fake.chmod(0o755)
    env, cwd = argv_sandbox

    mismatch = e2e_argv.parse_mismatch(str(fake), ["x"], env, cwd)

    assert mismatch is not None
    assert "boom" in mismatch
    assert "Usage" not in mismatch
