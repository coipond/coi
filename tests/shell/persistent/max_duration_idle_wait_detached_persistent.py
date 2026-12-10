"""
Test for coi shell - a session nobody is attached to (--background) is stopped at max_duration
without waiting for stop_idle_wait (persistent container).
"""

import os
import time

from support.helpers import (
    start_background_shell,
    wait_for_incus_status,
    write_idle_wait_config,
)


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
