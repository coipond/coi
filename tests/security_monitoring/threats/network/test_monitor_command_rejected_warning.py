"""Test for coi monitor - a connection attempt the firewall rejects.

Tests that:
- `coi monitor --format json` rates a C2-port attempt the firewall rejects a
  WARNING marked "rejected by the firewall", as the session monitor does, not
  a HIGH."""

import json
import subprocess
import time

from support.monitoring import hold_connect, monitored_shell

SLOT = 84
DESTINATION = "10.0.0.1:8080"

_CONFIG = """
[network]
mode = "allowlist"
allowed_domains = ["github.com"]

[monitoring]
enabled = true
auto_pause_on_high = false
auto_kill_on_critical = false
poll_interval_sec = 1
file_read_threshold_mb = 500
file_read_rate_mb_per_sec = 1000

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
    return [t for t in threats if DESTINATION in t.get("description", "")]


def test_monitor_command_rejected_warning(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, _CONFIG) as (container_name, holders):
        # A connected UDP socket stays in /proc/net/udp; a rejected TCP
        # connect is gone before coi monitor reads the table.
        host, port = DESTINATION.split(":")
        holders.append(hold_connect(container_name, host, int(port), proto="udp"))
        threats = []
        deadline = time.monotonic() + 45
        while not threats and time.monotonic() < deadline:
            threats = _monitor_threats(coi_binary, container_name)
            if not threats:
                time.sleep(2)
        assert len(threats) == 1, f"want one threat about {DESTINATION}, got {threats}"
        assert threats[0].get("level") == "warning", threats
        assert "rejected by the firewall" in threats[0].get("description", ""), threats
