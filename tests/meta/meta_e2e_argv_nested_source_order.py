"""
Test for scripts/check-e2e-argv.py - command lines come out in source order.

Tests that:
1. A command line nested inside another one is reported at its own line, not
   after the next top-level command line - ast.walk is breadth-first, so the
   collector must sort by line
"""

NESTED = """
subprocess.run([coi_binary, "outer", helper([coi_binary, "inner"])])
subprocess.run([coi_binary, "next"])
"""


def test_nested_source_order(e2e_argv, tmp_path):
    """
    Test the source-order sort with a nested command line.

    Flow:
    1. Write a source file with a coi_binary list inside a call inside
       another coi_binary list, then a second top-level command line
    2. Verify the collected order is outer, inner, next
    """
    path = tmp_path / "tests" / "x" / "nested.py"
    path.parent.mkdir(parents=True)
    path.write_text(NESTED)

    commands = e2e_argv.collect_command_lines(path)

    assert [cmd.argv for cmd in commands] == [["outer", "1"], ["inner"], ["next"]]
