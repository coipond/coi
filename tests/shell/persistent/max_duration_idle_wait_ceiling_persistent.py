"""
Test for coi shell - stop_idle_max_wait stops a session whose input never stops (persistent
container).
"""

import time

from support.helpers import (
    calculate_container_name,
    expect_pattern,
    incus_status,
    kill_coi_and_stop_container,
    send_keys,
    session_log_path,
    spawn_coi,
    type_keys_until,
    wait_for_container_ready,
    wait_for_prompt,
    write_idle_wait_config,
)

MAX_DURATION = 40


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


def test_max_duration_idle_wait_ceiling(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. max_duration = 40s, stop_idle_wait = 15s, stop_idle_max_wait = 20s
    2. Keep typing: the stop still comes, about 20 s past the limit
    """
    env = write_idle_wait_config(f"{MAX_DURATION}s", "15s", "20s", persistent=True)
    container_name = calculate_container_name(workspace_dir, 1)
    child = _start(coi_binary, workspace_dir, env)
    try:
        started = time.monotonic()
        # Typing well inside the ceiling must not be interrupted.
        type_keys_until(child, container_name, started + MAX_DURATION + 10)
        # Keep typing through the ceiling until the stop.
        deadline = time.monotonic() + 90
        stopped = False
        while time.monotonic() < deadline:
            send_keys(child, "x")
            time.sleep(0.2)
            send_keys(child, "\x7f")
            if incus_status(container_name) != "RUNNING":
                stopped = True
                break
            time.sleep(3)
        assert stopped, "stop_idle_max_wait must stop a session that is never idle"
        assert time.monotonic() - started >= MAX_DURATION + 15, (
            "the ceiling must not stop the session before it is reached"
        )
        # Nothing was sent, so coi starts a new session rather than resuming one.
        expect_pattern(
            child,
            r"max_duration reached: (restarting session|starting a new session)",
            timeout=90,
        )
        log = session_log_path(container_name).read_text(errors="replace")
        assert "stopping anyway" in log, f"the supervisor should log the ceiling stop:\n{log}"
    finally:
        kill_coi_and_stop_container(child, container_name)
