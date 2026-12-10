"""
Test for coi shell - stop_idle_wait holds the max_duration stop while the
user types (persistent container).

Tests that:
1. A container whose max_duration passed keeps running while keys arrive in
   its tmux session, and the attached client is told why
2. Once the input stops for stop_idle_wait, the session restarts in the same
   container (restart_on_max_duration)
3. With input that never stops, stop_idle_max_wait stops it anyway
4. Without restart_on_max_duration, the idle stop leaves the container
   stopped and coi exits
5. A session nobody is attached to (--background) is stopped at
   max_duration without waiting
6. An invalid stop_idle_wait fails the start
"""

import os
import subprocess
import time

from support.helpers import (
    calculate_container_name,
    child_output,
    container_config_get,
    expect_pattern,
    incus_status,
    kill_coi_and_stop_container,
    send_keys,
    session_log_path,
    spawn_coi,
    start_background_shell,
    type_keys_until,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    wait_for_text_on_screen,
    write_idle_wait_config,
)

MAX_DURATION = 40
NOTICE = "max_duration reached - the container stops after"


def _start(coi_binary, workspace_dir):
    child = spawn_coi(
        coi_binary, ["shell"], cwd=workspace_dir, env={"COI_USE_DUMMY": "1"}, timeout=300
    )
    wait_for_container_ready(child, timeout=90)
    wait_for_prompt(child, timeout=90)
    return child


def _wait_for_exit(child, timeout):
    deadline = time.monotonic() + timeout
    while child.isalive() and time.monotonic() < deadline:
        time.sleep(0.5)
    return not child.isalive()


def test_max_duration_waits_for_idle_input(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. max_duration = 40s, stop_idle_wait = 15s, restart on
    2. Keep typing until 35 s past the limit: the container keeps running,
       the notice is on screen
    3. Stop typing: within stop_idle_wait (plus slack) coi restarts the
       session in the same container
    """
    write_idle_wait_config(workspace_dir, f"{MAX_DURATION}s", "15s", persistent=True)
    container_name = calculate_container_name(workspace_dir, 1)
    child = _start(coi_binary, workspace_dir)
    try:
        started = time.monotonic()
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

        wait_for_prompt(child, timeout=120)
        assert wait_for_incus_status(container_name, "RUNNING", timeout=30) == "RUNNING"
        assert container_config_get(container_name, "volatile.uuid") == uuid_before, (
            "a persistent container must be started again, not replaced"
        )
    finally:
        kill_coi_and_stop_container(child, container_name)


def test_max_duration_idle_wait_ceiling(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. max_duration = 40s, stop_idle_wait = 15s, stop_idle_max_wait = 20s
    2. Keep typing: the stop still comes, about 20 s past the limit
    """
    write_idle_wait_config(workspace_dir, f"{MAX_DURATION}s", "15s", "20s", persistent=True)
    container_name = calculate_container_name(workspace_dir, 1)
    child = _start(coi_binary, workspace_dir)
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
        expect_pattern(child, r"max_duration reached: restarting session", timeout=90)
        log = session_log_path(container_name).read_text(errors="replace")
        assert "stopping anyway" in log, f"the supervisor should log the ceiling stop:\n{log}"
    finally:
        kill_coi_and_stop_container(child, container_name)


def test_max_duration_idle_wait_without_restart(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. max_duration = 40s, stop_idle_wait = 15s, restart off
    2. Keep typing until 25 s past the limit: the container keeps running
    3. Stop typing: the container stops, coi exits without a restart
    """
    write_idle_wait_config(workspace_dir, f"{MAX_DURATION}s", "15s", persistent=True, restart=False)
    container_name = calculate_container_name(workspace_dir, 1)
    child = _start(coi_binary, workspace_dir)
    try:
        started = time.monotonic()
        type_keys_until(child, container_name, started + MAX_DURATION + 25)
        assert wait_for_incus_status(container_name, "STOPPED", timeout=60) == "STOPPED", (
            "the idle session must be stopped"
        )
        assert _wait_for_exit(child, 60), "coi shell must exit once its container stopped"
        assert "restarting session" not in child_output(child), (
            "restart_on_max_duration is off: no restart"
        )
        assert incus_status(container_name) == "STOPPED", "the persistent container must stay"
    finally:
        kill_coi_and_stop_container(child, container_name)


def test_max_duration_idle_wait_detached_stops_at_once(
    coi_binary, cleanup_containers, workspace_dir
):
    """
    Flow:
    1. coi shell --background, max_duration = 30s, stop_idle_wait = 2m
    2. Nobody is attached: the container stops at max_duration, well before
       stop_idle_wait could pass
    """
    write_idle_wait_config(workspace_dir, "30s", "2m", "10m", persistent=True)
    container_name, _ = start_background_shell(
        coi_binary, workspace_dir, env={**os.environ, "COI_USE_DUMMY": "1"}, slot=1, timeout=180
    )
    started = time.monotonic()
    status = wait_for_incus_status(container_name, "STOPPED", timeout=100)
    assert status == "STOPPED", f"a detached session must stop at max_duration, is {status}"
    assert time.monotonic() - started < 30 + 60, (
        "a detached session must not wait for stop_idle_wait"
    )


def test_max_duration_idle_wait_invalid_fails_start(coi_binary, cleanup_containers, workspace_dir):
    """An invalid stop_idle_wait fails coi shell with the setting named."""
    write_idle_wait_config(workspace_dir, "1h", "soon", persistent=True)
    result = subprocess.run(
        [coi_binary, "shell", "--workspace", workspace_dir, "--background", "--slot", "1"],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=workspace_dir,
        env={**os.environ, "COI_USE_DUMMY": "1"},
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0, f"an invalid stop_idle_wait must fail the start:\n{output}"
    assert 'invalid stop_idle_wait "soon"' in output, output
