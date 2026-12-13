"""
Test for scripts/check-e2e-argv.py - command lines it skips.

Tests that:
1. A starred argument skips the command line
2. The `# argv-check: skip (<reason>)` marker skips it, on the first line of
   the literal and on a later line of a multi-line literal
3. A list not led by `coi_binary` is not collected
"""

SKIP_SOURCE = """
subprocess.run([coi_binary, *args])
subprocess.run([coi_binary, "shell", "--nope"])  # argv-check: skip (means a usage error)
subprocess.run(
    [
        coi_binary,
        "shell",
        alias,  # argv-check: skip (real alias)
    ]
)
subprocess.run(["incus", "list"])
"""


def test_collect_skips(e2e_argv, tmp_path):
    """
    Test that starred args and the marker skip, and a foreign list is not collected.

    Flow:
    1. Write a source file with each skip case and one foreign list
    2. Verify the collected command lines and their skip reasons
    """
    path = tmp_path / "tests" / "x" / "skips.py"
    path.parent.mkdir(parents=True)
    path.write_text(SKIP_SOURCE)

    commands = e2e_argv.collect_command_lines(path)

    assert [(cmd.argv, cmd.skip) for cmd in commands] == [
        (None, "starred argument"),
        (["shell", "--nope"], "means a usage error"),
        (["shell", "1"], "real alias"),
    ]
