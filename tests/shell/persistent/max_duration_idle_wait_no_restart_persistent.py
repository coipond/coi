"""
Test for coi shell - without restart_on_max_duration, the idle stop leaves the persistent
container stopped and coi exits.
"""

import time

from support.helpers import (
    calculate_container_name,
    child_output,
    incus_status,
    kill_coi_and_stop_container,
    spawn_coi,
    type_keys_until,
    wait_for_container_ready,
    wait_for_incus_status,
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


def _wait_for_exit(child, timeout):
    deadline = time.monotonic() + timeout
    while child.isalive() and time.monotonic() < deadline:
        time.sleep(0.5)
    return not child.isalive()


def test_max_duration_idle_wait_without_restart(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. max_duration = 40s, stop_idle_wait = 15s, restart off
    2. Keep typing until 25 s past the limit: the container keeps running
    3. Stop typing: the container stops, coi exits without a restart
    """
    env = write_idle_wait_config(f"{MAX_DURATION}s", "15s", persistent=True, restart=False)
    container_name = calculate_container_name(workspace_dir, 1)
    child = _start(coi_binary, workspace_dir, env)
    try:
        started = time.monotonic()
        type_keys_until(child, container_name, started + MAX_DURATION + 25)
        assert wait_for_incus_status(container_name, "STOPPED", timeout=60) == "STOPPED", (
            "the idle session must be stopped"
        )
        assert _wait_for_exit(child, 60), "coi shell must exit once its container stopped"
        assert "max_duration reached:" not in child_output(child), (
            "restart_on_max_duration is off: no restart"
        )
        assert incus_status(container_name) == "STOPPED", "the persistent container must stay"
    finally:
        kill_coi_and_stop_container(child, container_name)
