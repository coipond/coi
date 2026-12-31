"""
Test for coi shell - restart_on_max_duration replaces an ephemeral container.

Tests that:
1. An attached coi shell stopped at max_duration starts the session again
2. The stopped ephemeral container is replaced by a new one on the same slot
   (another volatile.uuid), with the conversation resumed
3. A process left running before the limit is gone
"""

import re
from pathlib import Path

from support.helpers import (
    calculate_container_name,
    child_output,
    container_config_get,
    exec_in,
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

MESSAGE = "beforelimit"
LEFTOVER = "sleep 777772"


def test_max_duration_restart_ephemeral(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Start coi shell (ephemeral) with max_duration = 60s and
       restart_on_max_duration = true
    2. Send a message, leave a detached process running in the container
    3. Wait for the limit to stop the container and coi to restart the session
    4. Verify a new container runs on the same slot, the message is back, the
       process is gone
    """
    (Path(workspace_dir) / ".coi").mkdir(exist_ok=True)
    (Path(workspace_dir) / ".coi" / "config.toml").write_text(
        """
[limits.runtime]
max_duration = "60s"
"""
    )
    # A project config cannot switch restart_on_max_duration on: it would
    # restart the session past the session limit. Trusted scope only.
    env = write_trusted_coi_config("[limits.runtime]\nrestart_on_max_duration = true\n")
    container_name = calculate_container_name(workspace_dir, 1)

    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env={**env, "COI_USE_DUMMY": "1"},
        timeout=240,
    )
    try:
        # === Phase 1: first session ===
        wait_for_container_ready(child, timeout=90)
        wait_for_prompt(child, timeout=90)
        # The tool resumes only a session that holds a message.
        with with_live_screen(child) as monitor:
            send_prompt(child, MESSAGE)
            assert wait_for_text_in_monitor(monitor, f"{MESSAGE}-BACK", timeout=30), (
                "the dummy tool should answer before the limit"
            )
        uuid_before = container_config_get(container_name, "volatile.uuid")
        assert uuid_before, f"no volatile.uuid on {container_name}"

        rc, out = exec_in(
            coi_binary, container_name, f"setsid -f {LEFTOVER} </dev/null >/dev/null 2>&1"
        )
        assert rc == 0, f"could not start the leftover process: {out}"
        rc, out = exec_in(coi_binary, container_name, f"pgrep -f '^{LEFTOVER}$'")
        assert rc == 0, f"leftover process not running before the limit: {out}"

        # === Phase 2: the limit stops the container, coi restarts the session ===
        expect_pattern(child, r"max_duration reached: restarting session", timeout=150)
        # Only a resumed launch prints "Resume mode:"; the first run's
        # "Starting session" can still be on the screen.
        wait_for_text_on_screen(child, "Resume mode:", timeout=150, include_raw=True)
        wait_for_text_on_screen(child, "Previous conversation:", timeout=90, include_raw=True)
        wait_for_prompt(child, timeout=90)

        # === Phase 3: a new container on the same slot ===
        assert wait_for_incus_status(container_name, "RUNNING", timeout=30) == "RUNNING"
        uuid_after = container_config_get(container_name, "volatile.uuid")
        assert uuid_after and uuid_after != uuid_before, (
            "an ephemeral container must be replaced by a new one"
        )
        rc, out = exec_in(coi_binary, container_name, f"pgrep -f '^{LEFTOVER}$'")
        assert rc == 1, f"the process left before the limit survived the restart: {out}"
        output = child_output(child)
        assert "Resuming session:" in output, "the restart must resume the session"
        assert re.search(rf"Previous conversation:[\s\S]*{MESSAGE}", output), (
            f"the restarted tool must show the conversation from before the limit:\n{output}"
        )
    finally:
        kill_coi_and_stop_container(child, container_name)
