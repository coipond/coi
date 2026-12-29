"""
Test for coi shell - restart_on_max_duration in a linked git worktree.

A linked worktree is mounted at its host path (preserve-path is auto-forced),
so the tool saves its conversation under the projects directory of that
path, not of /workspace. The restart at max_duration must look there: with
the old /workspace-only lookup the save looked like it held no conversation
and the restart started a new session instead of resuming.
"""

import re
import subprocess

from support.helpers import (
    calculate_container_name,
    child_output,
    expect_pattern,
    kill_coi_and_stop_container,
    send_prompt,
    spawn_coi,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    wait_for_text_in_monitor,
    wait_for_text_on_screen,
    with_live_screen,
    write_trusted_coi_config,
)

MESSAGE = "worktreelimit"


def _git(*args, cwd=None):
    subprocess.run(
        ["git", "-c", "user.email=t@t.dev", "-c", "user.name=t", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )


def test_max_duration_restart_worktree_persistent(coi_binary, tmp_path):
    """
    Flow:
    1. Create a git repo with a commit and a linked worktree
    2. Start coi shell from the worktree: persistent container,
       max_duration = 60s, restart_on_max_duration = true
    3. Send a message, wait for the limit to stop the container and coi to
       restart the session
    4. The restart resumes the conversation saved under the worktree's
       host path
    """
    main = tmp_path / "main"
    main.mkdir()
    _git("init", "-q", str(main))
    _git("commit", "-q", "--allow-empty", "-m", "init", cwd=str(main))
    wt = tmp_path / "wt"
    _git("worktree", "add", "-q", str(wt), cwd=str(main))

    (wt / ".coi").mkdir()
    (wt / ".coi" / "config.toml").write_text(
        """
[container]
persistent = true

[limits.runtime]
max_duration = "60s"
"""
    )
    # A project config cannot switch restart_on_max_duration on: it would
    # restart the session past the session limit. Trusted scope only.
    env = write_trusted_coi_config("[limits.runtime]\nrestart_on_max_duration = true\n")
    container_name = calculate_container_name(str(wt), 1)

    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=str(wt),
        env={**env, "COI_USE_DUMMY": "1"},
        timeout=240,
    )
    try:
        # === Phase 1: first session in the worktree ===
        wait_for_container_ready(child, timeout=90)
        wait_for_prompt(child, timeout=90)
        with with_live_screen(child) as monitor:
            send_prompt(child, MESSAGE)
            assert wait_for_text_in_monitor(monitor, f"{MESSAGE}-BACK", timeout=30), (
                "the dummy tool should answer before the limit"
            )

        # === Phase 2: the limit stops the container, coi restarts it ===
        # With a /workspace-only lookup the save looked empty and this line
        # said "starting a new session" instead.
        expect_pattern(child, r"max_duration reached: restarting session", timeout=150)
        # Only a resumed launch prints "Resume mode:"; the first run's
        # "Starting session" can still be on the screen.
        wait_for_text_on_screen(child, "Resume mode:", timeout=150, include_raw=True)
        wait_for_text_on_screen(child, "Previous conversation:", timeout=90, include_raw=True)
        wait_for_prompt(child, timeout=90)

        # === Phase 3: the conversation of the host-path project is back ===
        assert wait_for_incus_status(container_name, "RUNNING", timeout=30) == "RUNNING"
        output = child_output(child)
        assert "Resuming session:" in output, "the restart must resume the session"
        assert re.search(rf"Previous conversation:[\s\S]*{MESSAGE}", output), (
            "the restarted tool must show the conversation saved under "
            f"the worktree's host path:\n{output}"
        )
    finally:
        kill_coi_and_stop_container(child, container_name)
        # The shared cleanup_containers fixture keys on workspace_dir, which
        # this test does not use as the workspace, so delete explicitly.
        subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            text=True,
        )
