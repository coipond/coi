"""
Test for coi shell - a new session saves a stopped leftover before deleting it.

After a host reboot or a killed coi, an ephemeral session's container is left
Stopped and holds the session's newest tool config. A later launch on that
slot without --resume deletes the leftover to start fresh.

Tests that:
- the launch saves the leftover's session data first
- the save lands in the session that ran in the leftover, with its latest turns

Flow:
  session 1: write NEW into the tool config dir, kill coi (SIGKILL) and
             `incus stop --force` the container, so it is left Stopped unsaved
  session 2 (--slot 1, no --resume): poweroff
  session 1's saved copy on the host must hold NEW
"""

import os
import signal
import subprocess
from pathlib import Path

from pexpect import EOF, TIMEOUT

from support.helpers import (
    calculate_container_name,
    child_output,
    exec_in,
    incus_status,
    poweroff_and_wait,
    session_for_container,
    spawn_coi,
    wait_for_container_ready,
    wait_for_container_stopped,
    wait_for_prompt,
)

NEW = "COI_LEFTOVER_NEW_51c7"
SENTINEL = "coi-leftover-sentinel.txt"
SESSIONS_DIR = Path.home() / ".coi" / "sessions-claude"


def test_new_session_saves_stopped_leftover(coi_binary, cleanup_containers, workspace_dir):
    env = {"COI_USE_DUMMY": "1"}
    container_name = calculate_container_name(workspace_dir, 1)

    # === Session 1: write NEW, then leave the container Stopped and unsaved ===
    child = spawn_coi(coi_binary, ["shell"], cwd=workspace_dir, env=env, timeout=120)
    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)
    owner = session_for_container(SESSIONS_DIR, container_name)
    assert owner is not None, f"session 1 should have saved metadata for {container_name}"
    rc, out = exec_in(
        coi_binary,
        container_name,
        f"mkdir -p $HOME/.claude && echo {NEW} > $HOME/.claude/{SENTINEL}",
        user=1000,
    )
    assert rc == 0, f"writing NEW inside the container should succeed: {out}"
    os.kill(child.pid, signal.SIGKILL)
    try:
        child.expect(EOF, timeout=30)
    except TIMEOUT:
        pass
    child.close(force=True)
    subprocess.run(
        ["incus", "stop", container_name, "--force"],
        capture_output=True,
        timeout=60,
        check=False,
    )
    stopped, _ = wait_for_container_stopped(coi_binary, container_name, timeout=60)
    assert stopped and incus_status(container_name) == "STOPPED", (
        f"container {container_name} should be left Stopped, got {incus_status(container_name)!r}"
    )
    saved = SESSIONS_DIR / owner / ".claude" / SENTINEL
    assert not saved.exists(), "session 1 should not have saved NEW before the leftover save"

    # === Session 2: a new session on the same slot saves, then deletes, it ===
    child2 = spawn_coi(
        coi_binary, ["shell", "--slot", "1"], cwd=workspace_dir, env=env, timeout=120
    )
    wait_for_container_ready(child2, timeout=60)
    wait_for_prompt(child2, timeout=90)
    out2 = child_output(child2)
    poweroff_and_wait(child2, coi_binary, container_name)

    assert (
        f"Found stopped leftover container of session {owner}, saving its session data first"
        in out2
    ), f"the new session should save the stopped leftover before deleting it. Got:\n{out2}"
    assert saved.exists() and saved.read_text().strip() == NEW, (
        f"session 1's saved copy must hold NEW from the stopped leftover. Got:\n{out2}"
    )
