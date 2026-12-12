"""
Test for scripts/check-e2e-argv.py - the argv literals it collects.

Tests that:
1. A list led by `coi_binary` is collected with its literal elements
2. A tuple led by `self.coi_binary` is collected
3. A `spawn_coi(coi_binary, [...])` call's args are collected
4. A `spawn_coi(coi_binary, args=[...])` keyword list is collected
5. An f-string element keeps its constant parts, with a placeholder per field
6. A name element becomes the placeholder
"""

LITERALS = """
subprocess.run([coi_binary, "list", "--all"], capture_output=True)
subprocess.run((self.coi_binary, "kill", name))
child = spawn_coi(coi_binary, ["shell"], timeout=120)
child = spawn_coi(coi_binary, args=["shell", "--all"])
subprocess.run([coi_binary, "shell", f"--resume={sid}"])
subprocess.run([coi_binary, "file", "pull", f"{c}:/tmp/a", dest])
subprocess.run([coi_binary, "container", "start", container_name])
"""

LITERAL_EXPECTED = [
    ["list", "--all"],
    ["kill", "1"],
    ["shell"],
    ["shell", "--all"],
    ["shell", "--resume=1"],
    ["file", "pull", "1:/tmp/a", "1"],
    ["container", "start", "1"],
]


def test_collect_literals(e2e_argv, tmp_path):
    """
    Test that each argv literal shape yields the checked argv.

    Flow:
    1. Write a source file using each collected literal shape
    2. Verify the collected argvs, placeholders included
    """
    path = tmp_path / "tests" / "x" / "one.py"
    path.parent.mkdir(parents=True)
    path.write_text(LITERALS)

    commands = e2e_argv.collect_command_lines(path)

    assert [cmd.argv for cmd in commands] == LITERAL_EXPECTED
    assert all(cmd.skip is None for cmd in commands)
