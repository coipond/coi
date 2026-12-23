"""
Test for coi shell - stop_idle_wait with an ephemeral container.

Tests that:
1. An ephemeral container whose max_duration passed keeps running while the
   user types
2. Once the input stops for stop_idle_wait, coi restarts the session in a
   new container on the same slot, with the conversation resumed
"""

import time

from support.helpers import (
    calculate_container_name,
    container_config_get,
    expect_pattern,
    kill_coi_and_stop_container,
    send_prompt,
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
MESSAGE = "beforeidle"


def test_max_duration_idle_wait_ephemeral(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Ephemeral container, max_duration = 40s, stop_idle_wait = 15s, restart on
    2. Send a message, then keep typing until 30 s past the limit
    3. Stop typing: coi restarts the session in a new container, resumed
    """
    env = write_idle_wait_config(f"{MAX_DURATION}s", "15s")
    container_name = calculate_container_name(workspace_dir, 1)
    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env={**env, "COI_USE_DUMMY": "1"},
        timeout=300,
    )
    try:
        wait_for_container_ready(child, timeout=90)
        wait_for_prompt(child, timeout=90)
        started = time.monotonic()
        # The tool resumes only a session that holds a message.
        with with_live_screen(child) as monitor:
            send_prompt(child, MESSAGE)
            assert wait_for_text_in_monitor(monitor, f"{MESSAGE}-BACK", timeout=30), (
                "the dummy tool should answer before the limit"
            )
        uuid_before = container_config_get(container_name, "volatile.uuid")
        assert uuid_before, f"no volatile.uuid on {container_name}"

        type_keys_until(child, container_name, started + MAX_DURATION + 30)

        stopped_typing = time.monotonic()
        expect_pattern(child, r"max_duration reached: restarting session", timeout=60)
        assert time.monotonic() - stopped_typing >= 10, "stopped before stop_idle_wait"

        wait_for_text_on_screen(child, "Resume mode:", timeout=150, include_raw=True)
        wait_for_prompt(child, timeout=90)
        assert wait_for_incus_status(container_name, "RUNNING", timeout=30) == "RUNNING"
        assert container_config_get(container_name, "volatile.uuid") != uuid_before, (
            "an ephemeral container must be replaced by a new one"
        )
    finally:
        kill_coi_and_stop_container(child, container_name)
