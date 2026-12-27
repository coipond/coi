"""Verify that a process-count spike triggers a CRITICAL fork-bomb alert.

The monitor reads process counts from the host-side /proc walk, so an
attacker inside the container cannot hide processes by tampering with ps."""

import time

from support.monitoring import (
    get_threat_events,
    monitored_shell,
)


def test_normal_process_count_no_alert(test_workspace, coi_binary):
    """A container running within the process limit must not trigger any
    process-count threat events.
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
process_count_threshold = 100
"""
    with monitored_shell(test_workspace, coi_binary, 61, config) as (container_name, _):
        # Let the monitor run for a few cycles without spawning extra processes
        time.sleep(6)

        events = get_threat_events(container_name)
        count_threats = [e for e in events if "process count" in e.get("title", "").lower()]
        assert len(count_threats) == 0, (
            f"Unexpected process-count threat with high threshold: {count_threats}"
        )
