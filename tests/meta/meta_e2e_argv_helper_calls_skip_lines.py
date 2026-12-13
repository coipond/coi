"""
Test for scripts/check-e2e-argv.py - coi_binary calls whose argv is unreadable.

Tests that:
1. A helper call whose arguments after the binary are not argv (a workspace
   dir, an env) prints a skip instead of being dropped silently
2. `spawn_coi(coi_binary, args_name)` with a name instead of a literal prints
   a skip
3. A call whose first argument after the binary is a flag - the helper adds
   the subcommand around the rest - prints a skip
4. A constant-args call of a helper that is not a known argv passthrough
   (run_audit, which builds argv itself) prints a skip
5. An `args=` list starting with a flag - extra args a helper appends after
   the subcommand it adds - prints a skip
"""

SKIP_HELPERS = """
kill_workspace_containers(coi_binary, workspace_dir, env)
spawn_coi(coi_binary, args_name)
run_audit(coi_binary, "--file", log)
run_audit(coi_binary, "list")
_run_shell(coi_binary, ws, env, args=("--container", name))
"""


def test_helper_calls_skip_lines(e2e_argv, tmp_path):
    """
    Test that unreadable coi_binary calls report a skip.

    Flow:
    1. Write a source file with all five unreadable call forms
    2. Verify each is collected with argv None and the skip reason
    """
    path = tmp_path / "tests" / "x" / "helpers.py"
    path.parent.mkdir(parents=True)
    path.write_text(SKIP_HELPERS)

    commands = e2e_argv.collect_command_lines(path)

    assert [(cmd.argv, cmd.skip) for cmd in commands] == [(None, "argv not literal")] * 5
