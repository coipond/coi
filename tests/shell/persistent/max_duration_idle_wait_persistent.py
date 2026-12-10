"""
Test for coi shell - stop_idle_wait holds the max_duration stop while the
user types.

Tests that:
1. A container whose max_duration passed keeps running while keys arrive in
   its tmux session
2. Once the input stops for stop_idle_wait, the container is stopped and the
   session restarted (restart_on_max_duration)
3. With input that never stops, stop_idle_max_wait stops it anyway
"""

import time
from pathlib import Path

from support.helpers import (
    calculate_container_name,
    expect_pattern,
    incus_status,
    kill_coi_and_stop_container,
    send_keys,
    session_log_path,
    spawn_coi,
    wait_for_container_ready,
    wait_for_prompt,
)

MAX_DURATION = 40


def _write_config(workspace_dir, idle_wait, idle_max_wait):
    (Path(workspace_dir) / ".coi").mkdir(exist_ok=True)
    (Path(workspace_dir) / ".coi" / "config.toml").write_text(
        f"""
[container]
persistent = true

[limits.runtime]
max_duration = "{MAX_DURATION}s"
restart_on_max_duration = true
stop_idle_wait = "{idle_wait}"
stop_idle_max_wait = "{idle_max_wait}"
"""
    )


def _type_until(child, container_name, until):
    """Type a key and erase it every 3 s until the monotonic time until,
    asserting the container keeps running meanwhile."""
    while time.monotonic() < until:
        send_keys(child, "x")
        time.sleep(0.2)
        send_keys(child, "\x7f")
        assert incus_status(container_name) == "RUNNING", (
            "the container was stopped while the user was typing"
        )
        time.sleep(3)


def _start(coi_binary, workspace_dir):
    child = spawn_coi(
        coi_binary, ["shell"], cwd=workspace_dir, env={"COI_USE_DUMMY": "1"}, timeout=300
    )
    wait_for_container_ready(child, timeout=90)
    wait_for_prompt(child, timeout=90)
    return child


def test_max_duration_waits_for_idle_input(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. max_duration = 40s, stop_idle_wait = 15s
    2. Keep typing until 35 s past the limit: the container keeps running
    3. Stop typing: within stop_idle_wait (plus slack) coi restarts the session
    """
    _write_config(workspace_dir, "15s", "5m")
    container_name = calculate_container_name(workspace_dir, 1)
    child = _start(coi_binary, workspace_dir)
    try:
        started = time.monotonic()
        _type_until(child, container_name, started + MAX_DURATION + 35)

        log = session_log_path(container_name).read_text(errors="replace")
        assert "without input" in log, f"the supervisor should log the idle wait:\n{log}"

        stopped_typing = time.monotonic()
        expect_pattern(child, r"max_duration reached: restarting session", timeout=60)
        waited = time.monotonic() - stopped_typing
        assert waited >= 10, f"stopped {waited:.0f}s after the last key, before stop_idle_wait"
    finally:
        kill_coi_and_stop_container(child, container_name)


def test_max_duration_idle_wait_ceiling(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. max_duration = 40s, stop_idle_wait = 15s, stop_idle_max_wait = 20s
    2. Keep typing: the stop still comes, about 20 s past the limit
    """
    _write_config(workspace_dir, "15s", "20s")
    container_name = calculate_container_name(workspace_dir, 1)
    child = _start(coi_binary, workspace_dir)
    try:
        started = time.monotonic()
        # Typing well inside the ceiling must not be interrupted.
        _type_until(child, container_name, started + MAX_DURATION + 10)
        # Keep typing in the background of the wait for the stop.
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
        expect_pattern(child, r"max_duration reached: restarting session", timeout=90)
    finally:
        kill_coi_and_stop_container(child, container_name)
