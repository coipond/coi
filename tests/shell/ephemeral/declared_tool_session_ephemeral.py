"""
Test for coi shell - a tool declared in ~/.coi/tools/<name>/tool.toml.

Tests that:
1. The tool launches with launch_args, {session_id} expanded to coi's session
2. config_files are copied from the host config_dir
3. [sandbox_settings] are merged into the host sandbox_settings_file
4. The sandbox context is written to auto_context_file
5. [env] is set, {workspace} expanded to the container workspace
6. The session is saved to ~/.coi/sessions-<name>, and --resume launches
   with resume_args and the session ID found by [session] files

A recorder script stands in for the tool (the definition's binary). It writes
what it saw at launch to a marker file in the workspace and a session file in
its config dir, then stays alive like an agent would. COI_USE_DUMMY is not set:
it would replace the launched binary.
"""

import json
import subprocess
from pathlib import Path

from support.helpers import (
    calculate_container_name,
    launch_recorded_tool,
    saved_sessions,
    wait_for_incus_status,
    write_trusted_coi_config,
)

MARKER = ".coi-declared-tool-marker"
SESSION_NAME = "chat-e2e"

DEFINITION = """
binary = "/workspace/fake-agent.sh"
launch_args = ["--new={session_id}"]
resume_args = ["--chat={session_id}"]
continue_args = ["--continue"]
config_dir = ".recorder"
config_files = ["auth.json"]
sandbox_settings_file = "settings.json"
auto_context_file = "CONTEXT.md"

[sandbox_settings]
coi_sandbox = true

[env]
RECORDER_OUT = "{workspace}/.recorder-out"

[session]
files = "history/*.md"
"""

RECORDER = f"""#!/bin/sh
cfg="/home/code/.recorder"
out="$(dirname "$0")/{MARKER}"
mkdir -p "$cfg/history"
printf 'turn\\n' > "$cfg/history/{SESSION_NAME}.md"
{{
    printf 'argv=%s\\n' "$*"
    printf 'env=%s\\n' "$RECORDER_OUT"
    printf 'auth=%s\\n' "$(cat "$cfg/auth.json")"
    printf 'settings=%s\\n' "$(tr -d '\\n' < "$cfg/settings.json")"
    printf 'context=%s\\n' "$(grep -c 'COI Sandbox Environment' "$cfg/CONTEXT.md")"
}} > "$out.tmp"
mv "$out.tmp" "$out"
exec sleep 300
"""


def test_declared_tool_session(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """
    coi shell with a declared tool seeds its config, sets its env and context,
    saves its session and resumes it with resume_args.

    Flow:
    1. Write the definition and the host config dir into a fake HOME
    2. coi shell --background: check the recorded launch state
    3. incus stop --force the container, so its session data is unsaved
    4. coi shell --background --resume: coi saves the stopped container to
       sessions-recorder, finds the session file and launches with
       --chat=<name>
    """
    container_name = calculate_container_name(workspace_dir, 1)

    fake_home = tmp_path / "fake_home"
    tool_dir = fake_home / ".coi" / "tools" / "recorder"
    tool_dir.mkdir(parents=True)
    (tool_dir / "tool.toml").write_text(DEFINITION)
    host_cfg = fake_home / ".recorder"
    host_cfg.mkdir()
    (host_cfg / "auth.json").write_text("host-auth")
    (host_cfg / "settings.json").write_text('{"user_key": "kept"}')

    script = Path(workspace_dir) / "fake-agent.sh"
    script.write_text(RECORDER)
    script.chmod(0o755)
    marker = Path(workspace_dir) / MARKER
    sessions_dir = fake_home / ".coi" / "sessions-recorder"

    env = write_trusted_coi_config('[tool]\nname = "recorder"\n')
    env.pop("COI_USE_DUMMY", None)
    env["HOME"] = str(fake_home)

    # === Phase 1: new session ===

    recorded = launch_recorded_tool(coi_binary, workspace_dir, env, marker)

    sessions = saved_sessions(sessions_dir, workspace_dir)
    assert len(sessions) == 1, f"one session should be recorded in {sessions_dir}: {sessions}"
    session_id = next(iter(sessions))
    assert recorded.get("argv") == f"--new={session_id}", (
        f"the tool should launch with launch_args and coi's session ID: {recorded}"
    )
    assert recorded.get("auth") == "host-auth", f"auth.json was not copied: {recorded}"
    settings = json.loads(recorded.get("settings") or "{}")
    assert settings.get("user_key") == "kept" and settings.get("coi_sandbox") is True, (
        f"[sandbox_settings] should merge into the host settings.json: {recorded}"
    )
    assert recorded.get("context") == "1", (
        f"CONTEXT.md should hold one sandbox context block: {recorded}"
    )
    assert recorded.get("env") == "/workspace/.recorder-out", (
        f"[env] should be set with {{workspace}} expanded: {recorded}"
    )

    # === Phase 2: leave the container stopped with its session unsaved ===

    subprocess.run(
        ["incus", "stop", container_name, "--force"],
        capture_output=True,
        timeout=60,
        check=False,
    )
    status = wait_for_incus_status(container_name, "STOPPED")
    assert status == "STOPPED", f"{container_name} should be stopped, got {status!r}"

    # === Phase 3: resume ===

    recorded = launch_recorded_tool(coi_binary, workspace_dir, env, marker, "--resume")

    saved = sessions_dir / session_id / ".recorder" / "history" / f"{SESSION_NAME}.md"
    assert saved.exists(), f"the session should be saved to sessions-recorder: {saved}"
    assert recorded.get("argv") == f"--chat={SESSION_NAME}", (
        f"--resume should launch with resume_args and the found session ID: {recorded}"
    )
