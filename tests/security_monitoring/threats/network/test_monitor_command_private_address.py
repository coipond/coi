"""Test for coi monitor - a private address in restricted mode.

Tests that:
- `coi monitor --format json` in restricted mode flags a connected UDP socket
  to a private address on a port no check but the private-address one flags,
  as the session monitor does."""

import json
import subprocess
import time

from support.monitoring import hold_connect, monitored_shell

SLOT = 85
DESTINATION = "172.31.254.30:9"

_CONFIG = """
[network]
mode = "restricted"

[monitoring]
enabled = true
auto_pause_on_high = false
auto_kill_on_critical = false
poll_interval_sec = 1

[monitoring.nft]
enabled = false
"""


def _monitor_threats(coi_binary, container_name):
    """Run `coi monitor --format json` once; return its threats about
    DESTINATION."""
    result = subprocess.run(
        [coi_binary, "monitor", container_name, "--format", "json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"coi monitor failed: {result.stderr}"
    threats = json.loads(result.stdout).get("threats") or []
    return [t for t in threats if f"to {DESTINATION}: " in t.get("description", "")]


def test_monitor_command_private_address(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, _CONFIG) as (container_name, holders):
        host, port = DESTINATION.split(":")
        holders.append(hold_connect(container_name, host, int(port), proto="udp"))
        threats = []
        deadline = time.monotonic() + 45
        while not threats and time.monotonic() < deadline:
            threats = _monitor_threats(coi_binary, container_name)
            if not threats:
                time.sleep(2)
        assert len(threats) == 1, f"want one threat about {DESTINATION}, got {threats}"
        assert "Private address" in threats[0].get("description", ""), threats
