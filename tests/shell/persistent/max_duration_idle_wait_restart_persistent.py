"""
Test for coi shell - stop_idle_wait holds the max_duration stop while the user types, then the
session restarts in the same container once the input stops (persistent
container, restart_on_max_duration).
"""

import time

from support.helpers import (
    calculate_container_name,
    container_config_get,
    expect_pattern,
    kill_coi_and_stop_container,
    send_prompt,
    session_log_path,
    spawn_coi,
    type_keys_until,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    wait_for_text_in_monitor,
    wait_for_text_on_screen,
    with_live_screen,
    write_idle_wait_config,
)

MAX_DURATION = 40
NOTICE = "max_duration reached - the container stops after"
MESSAGE = "beforeidle"


def _start(coi_binary, workspace_dir, env):
    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env={**env, "COI_USE_DUMMY": "1"},
        timeout=300,
    )
    wait_for_container_ready(child, timeout=90)
    wait_for_prompt(child, timeout=90)
    return child


def test_max_duration_waits_for_idle_input(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. max_duration = 40s, stop_idle_wait = 15s, restart on; send a message
       first, since the tool resumes only a session that holds one
    2. Keep typing until 35 s past the limit: the container keeps running,
       the notice is on screen
    3. Stop typing: within stop_idle_wait (plus slack) coi restarts the
       session in the same container
    """
    env = write_idle_wait_config(f"{MAX_DURATION}s", "15s", persistent=True)
    container_name = calculate_container_name(workspace_dir, 1)
    child = _start(coi_binary, workspace_dir, env)
    try:
        started = time.monotonic()
        with with_live_screen(child) as monitor:
            send_prompt(child, MESSAGE)
            assert wait_for_text_in_monitor(monitor, f"{MESSAGE}-BACK", timeout=30), (
                "the dummy tool should answer before the limit"
            )
        uuid_before = container_config_get(container_name, "volatile.uuid")
        type_keys_until(child, container_name, started + MAX_DURATION + 5)
        wait_for_text_on_screen(child, NOTICE, timeout=15, include_raw=True)
        type_keys_until(child, container_name, started + MAX_DURATION + 35)

        log = session_log_path(container_name).read_text(errors="replace")
        assert "without input" in log, f"the supervisor should log the idle wait:\n{log}"

        stopped_typing = time.monotonic()
        expect_pattern(child, r"max_duration reached: restarting session", timeout=60)
        waited = time.monotonic() - stopped_typing
        assert waited >= 10, f"stopped {waited:.0f}s after the last key, before stop_idle_wait"

        # Only a resumed launch prints "Resume mode:"; the first prompt can still be on screen.
        wait_for_text_on_screen(child, "Resume mode:", timeout=120, include_raw=True)
        wait_for_prompt(child, timeout=90)
        assert wait_for_incus_status(container_name, "RUNNING", timeout=30) == "RUNNING"
        assert container_config_get(container_name, "volatile.uuid") == uuid_before, (
            "a persistent container must be started again, not replaced"
        )
    finally:
        kill_coi_and_stop_container(child, container_name)
