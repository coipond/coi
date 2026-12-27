"""Verify that a sudden burst of new processes triggers a CRITICAL spawn-rate alert.

Unlike the absolute-count check (TestForkBombDetection), spawn-rate detection
fires when the process delta between two consecutive polls exceeds the configured
threshold — even if the total process count is still below the absolute limit."""

import subprocess
import time

from support.monitoring import (
    get_threat_events,
    monitored_shell,
)


def test_spawn_rate_disabled_when_threshold_zero(test_workspace, coi_binary):
    """With process_spawn_rate_threshold = 0 (disabled), a burst of new processes
    must not trigger any spawn-rate threat events.
    """
    config = """
[network]
mode = "open"

[monitoring]
enabled = true
auto_pause_on_high = true
auto_kill_on_critical = true
poll_interval_sec = 1
file_read_threshold_mb = 500
file_read_rate_mb_per_sec = 1000
process_count_threshold = 9999
process_spawn_rate_threshold = 0
"""
    with monitored_shell(test_workspace, coi_binary, 63, config) as (container_name, _):
        time.sleep(3)

        # Spawn 25 processes — with threshold=0 this should not trigger any alert
        subprocess.Popen(
            [
                "incus",
                "exec",
                container_name,
                "--",
                "bash",
                "-c",
                "for i in $(seq 1 25); do sleep 60 & done",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        time.sleep(6)

        events = get_threat_events(container_name)
        rate_events = [e for e in events if "spawn rate" in e.get("title", "").lower()]
        assert len(rate_events) == 0, (
            f"Unexpected spawn-rate threat with threshold=0: {rate_events}"
        )
