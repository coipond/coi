"""
Test for scripts/check-e2e-argv.py - coi command lines built by helpers.

Tests that:
1. `run_coi_command(coi_binary, "shell", "--resume", sid)` is collected with
   the constant arguments as argv and the name placeholdered
2. `run_coi(self.coi_binary, [...])` is collected from the list argument
"""

COLLECT_HELPERS = """
run_coi_command(coi_binary, "shell", "--resume", sid)
run_coi(self.coi_binary, ["shell", "--resume", sid])
"""

HELPER_EXPECTED = [
    ["shell", "--resume", "1"],
    ["shell", "--resume", "1"],
]


def test_helper_calls_collected(e2e_argv, tmp_path):
    """
    Test that argv-carrying helper calls are collected.

    Flow:
    1. Write a source file with the constant-args and list-arg helper forms
    2. Verify both argvs are collected with no skip
    """
    path = tmp_path / "tests" / "x" / "helpers.py"
    path.parent.mkdir(parents=True)
    path.write_text(COLLECT_HELPERS)

    commands = e2e_argv.collect_command_lines(path)

    assert [cmd.argv for cmd in commands] == HELPER_EXPECTED
    assert all(cmd.skip is None for cmd in commands)
