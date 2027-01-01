"""
Test for coi shell --resume - [tool] memory = "fresh" after a crash in a
later session: the container holds the crashed session's only unsaved copy,
so the resume of the earlier session saves it into that session before
clearing.

Tests that, for claude and codex (the dummy stands in for the tool's launch,
coi still handles the tool's real config dir):
1. --resume of the earlier session restores its own memory, and the output
   names the later session whose unsaved memory was saved
2. the later session now holds the container's copy and can be resumed
3. resuming the later session brings its own turns back

Flow:
  1. memory = "fresh", persistent; start session 1, plant memory, power off
     (saved)
  2. plain coi shell = session 2: one message, plant newer memory, kill coi
     (no save), stop the container
  3. --resume=<session 1>: session 2's memory saved into session 2, session
     1's memory restored; power off
  4. --resume=<session 2>: its saved memory restored
"""

import signal
import subprocess

import pytest

from support.helpers import (
    calculate_container_name,
    child_output_text,
    container_cat,
    exec_in,
    exit_tool_to_bash,
    leave_session,
    memory_tools,
    send_prompt,
    spawn_shell_ready,
    wait_for,
    wait_for_container_stopped,
    wait_for_text_in_monitor,
    with_live_screen,
    write_trusted_coi_config,
)

OLD = "old"
NEW = "new"


@pytest.mark.parametrize("tool_name", sorted(memory_tools("saves-crashed-later")))
def test_resume_fresh_saves_crashed_later_session(
    coi_binary, cleanup_containers, workspace_dir, tmp_path, tool_name
):
    spec = memory_tools("saves-crashed-later")[tool_name]
    container = calculate_container_name(workspace_dir, 1)
    memory = spec["memory"]

    fake_home = tmp_path / "fake_home"
    for rel, content in spec["seed"].items():
        path = fake_home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    env = write_trusted_coi_config(
        f'[tool]\nname = "{tool_name}"\nmemory = "fresh"\n[container]\npersistent = true\n'
    )
    env["HOME"] = str(fake_home)
    env["COI_USE_DUMMY"] = "1"
    sessions_dir = fake_home / ".coi" / f"sessions-{tool_name}"
    config_dir = f".{tool_name}"

    def session_dirs():
        return sorted(p.name for p in sessions_dir.iterdir() if (p / "metadata.json").is_file())

    try:
        # === Phase 1: save a session that holds planted memory ===
        child = spawn_shell_ready(coi_binary, workspace_dir, env)
        rc, out = exec_in(
            coi_binary,
            container,
            f"mkdir -p $(dirname {memory}) && echo {OLD} > {memory}",
            user=1000,
        )
        assert rc == 0, f"planting memory failed: {out}"
        assert exit_tool_to_bash(child), "the tool did not exit to bash"
        leave_session(child, "sudo poweroff", require_exit=True)
        stopped, last = wait_for_container_stopped(coi_binary, container)
        assert stopped, f"{container} still running after poweroff: {last.stdout}{last.stderr}"
        assert len(session_dirs()) == 1, f"expected one saved session: {session_dirs()}"
        first_session = session_dirs()[0]

        # === Phase 2: a later session plants newer memory and coi dies ===
        child = spawn_shell_ready(coi_binary, workspace_dir, env)
        assert wait_for(lambda: len(session_dirs()) == 2, timeout=30), (
            f"the later session never recorded itself: {session_dirs()}"
        )
        later_session = next(s for s in session_dirs() if s != first_session)
        # A session that never got a message writes no transcript, and claude
        # then has nothing to resume once the saved memory is restored.
        with with_live_screen(child) as monitor:
            send_prompt(child, "session 2 message")
            responded = wait_for_text_in_monitor(monitor, "session 2 message-BACK", timeout=30)
            assert responded, "the fake tool on the later session should respond"
        rc, out = exec_in(coi_binary, container, f"echo {NEW} > {memory}", user=1000)
        assert rc == 0, f"planting the newer memory failed: {out}"
        child.kill(signal.SIGKILL)  # coi dies: the later session is never saved
        child.close()
        subprocess.run(
            [coi_binary, "container", "stop", container], capture_output=True, timeout=60
        )
        stopped, last = wait_for_container_stopped(coi_binary, container)
        assert stopped, f"{container} still running after stop: {last.stdout}{last.stderr}"
        assert not (sessions_dir / later_session / config_dir).is_dir(), (
            "the killed session must hold no saved copy before the resume"
        )

        # === Phase 3: --resume saves the crashed session, restores session 1 ===
        child = spawn_shell_ready(coi_binary, workspace_dir, env, f"--resume={first_session}")
        text = child_output_text(child)
        assert later_session in text, (
            f"--resume must name the session whose memory it saves:\n{text}"
        )
        ok, content = container_cat(coi_binary, container, memory, user=1000)
        assert ok and content.strip() == OLD, (
            f"--resume should have restored the saved memory: {content!r}"
        )
        assert (sessions_dir / later_session / config_dir).is_dir(), (
            "the crashed session must hold the container's copy"
        )
        assert exit_tool_to_bash(child), "the tool did not exit to bash"
        leave_session(child, "sudo poweroff", require_exit=True)
        stopped, last = wait_for_container_stopped(coi_binary, container)
        assert stopped, f"{container} still running after poweroff: {last.stdout}{last.stderr}"

        # === Phase 4: --resume of the saved-later session brings its turns back ===
        child = spawn_shell_ready(coi_binary, workspace_dir, env, f"--resume={later_session}")
        ok, content = container_cat(coi_binary, container, memory, user=1000)
        assert exit_tool_to_bash(child), "the tool did not exit to bash"
        leave_session(child, "sudo poweroff", require_exit=True)
        assert NEW in content, (
            f"--resume of the later session must restore its saved turns: {content!r}"
        )
    finally:
        subprocess.run(
            [coi_binary, "container", "delete", container, "--force"],
            capture_output=True,
            timeout=30,
        )
