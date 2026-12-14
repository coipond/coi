"""
Test that `coi shell --background --no-tool` sets the container up and runs bash, not the tool.

Tests that, for --no-tool and for its older name --debug:
1. The launch succeeds and the container runs
2. The tool's config is set up as for a normal launch (~/.claude/settings.json)
3. The background tmux session runs bash, and no tool process is started
4. A command sent to the session runs in that bash
"""

import os
import subprocess
import time

import pytest

from support.helpers import exec_in, start_background_shell, tmux_as_code_user
from support.tool_config import seed_fake_claude_home


@pytest.mark.parametrize("flag", ["--no-tool", "--debug"])
def test_no_tool_runs_bash(coi_binary, cleanup_containers, workspace_dir, tmp_path, flag):
    """
    Flow:
    1. Write .coi/config.toml with [tool] name = "claude"
    2. Start `coi shell --background <flag>` (no COI_USE_DUMMY: the real tool would start)
       with a fake HOME that has ~/.claude: coi sets up Claude's config only when the host has it
    3. Check the container's tool config exists
    4. Check the tmux pane runs bash and no claude process runs
    5. Send a command to the session and find its output
    6. Delete the container
    """
    config_dir = os.path.join(workspace_dir, ".coi")
    os.makedirs(config_dir, exist_ok=True)
    with open(os.path.join(config_dir, "config.toml"), "w") as f:
        f.write('[tool]\nname = "claude"\n')

    env = {k: v for k, v in os.environ.items() if k != "COI_USE_DUMMY"}
    env["HOME"] = str(seed_fake_claude_home(tmp_path))
    container_name, _ = start_background_shell(
        coi_binary, workspace_dir, env, debug=False, extra_args=(flag,)
    )

    try:
        code, out = exec_in(
            coi_binary, container_name, "test -f /home/code/.claude/settings.json", user=1000
        )
        assert code == 0, f"{flag}: the tool config should be set up. output: {out}"

        tmux_session = f"coi-{container_name}"
        pane_command = tmux_as_code_user(
            coi_binary,
            container_name,
            "display-message",
            "-p",
            "-t",
            tmux_session,
            "#{pane_current_command}",
        ).strip()
        assert pane_command == "bash", (
            f"{flag}: the tmux session should run bash, not the tool. got: {pane_command!r}"
        )

        code, out = exec_in(coi_binary, container_name, "pgrep -x claude")
        assert code != 0, f"{flag}: no claude process should run. pgrep: {out}"

        tmux_as_code_user(
            coi_binary,
            container_name,
            "send-keys",
            "-t",
            tmux_session,
            "echo NO_TOOL_$((40+2))",
            "Enter",
        )
        captured = ""
        for _ in range(20):
            captured = tmux_as_code_user(
                coi_binary, container_name, "capture-pane", "-p", "-t", tmux_session
            )
            if "NO_TOOL_42" in captured:
                break
            time.sleep(0.5)
        assert "NO_TOOL_42" in captured, (
            f"{flag}: a command sent to the session should run in its bash. pane:\n{captured}"
        )
    finally:
        subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            timeout=60,
        )
