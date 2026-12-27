"""End-to-end tests for host-side PROC_EVENTS monitoring via NETLINK_CONNECTOR."""

import subprocess
import time

from support.monitoring import (
    get_threat_events,
    monitored_shell,
)


def test_python_socket_exec_detected(test_workspace, coi_binary):
    """Executing a Python reverse-shell one-liner triggers a HIGH proc_event threat."""
    config = """
[network]
mode = "open"

[monitoring]
enabled = true
auto_pause_on_high = false
auto_kill_on_critical = false
poll_interval_sec = 1
file_read_threshold_mb = 500
file_read_rate_mb_per_sec = 1000
process_count_threshold = 9999
process_spawn_rate_threshold = 9999
"""
    with monitored_shell(test_workspace, coi_binary, 67, config) as (container_name, _):
        # Allow security monitor and PROC_EVENTS subscription to initialise.
        time.sleep(3)

        # Run a Python one-liner whose cmdline contains "python3" and
        # "socket.socket", matching the python3-socket exec pattern.
        # Re-fire on a cadence: PROC_EVENT_EXEC fires once per execve, and the
        # proc-connector subscription may not be active yet while the daemon is
        # still starting under CI load, so a single exec can be missed. Each
        # launch is a fresh execve, guaranteeing one fires after subscription.
        def fire():
            subprocess.Popen(
                [
                    "incus",
                    "exec",
                    container_name,
                    "--",
                    "python3",
                    "-c",
                    "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.close()",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        fire()

        # Poll until the proc_event threat appears.
        proc_events = []
        events = []
        for i in range(40):
            events = get_threat_events(container_name)
            proc_events = [
                e
                for e in events
                if e.get("category") == "proc_event"
                and e.get("evidence", {}).get("proc_event", {}).get("pattern") == "python3-socket"
            ]
            if proc_events:
                break
            if i % 3 == 2:
                fire()
            time.sleep(1)

        assert len(proc_events) > 0, (
            f"Expected proc_event threat for python socket one-liner, got events: {events}"
        )
        assert proc_events[0].get("level") == "high", (
            f"Expected high level, got: {proc_events[0].get('level')}"
        )
