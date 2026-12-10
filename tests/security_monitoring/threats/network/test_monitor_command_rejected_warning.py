"""Test for coi monitor - a connection attempt the firewall rejects.

Tests that:
- `coi monitor --format json` rates a C2-port attempt the firewall rejects a
  WARNING marked "rejected by the firewall", as the session monitor does, not
  a HIGH."""

from support.monitoring import (
    hold_connect,
    monitored_shell,
    wait_for_monitor_command_threats,
)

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


def test_monitor_command_rejected_warning(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, _CONFIG) as (container_name, holders):
        # A connected UDP socket stays in /proc/net/udp; a rejected TCP
        # connect is gone before coi monitor reads the table.
        host, port = DESTINATION.split(":")
        holders.append(hold_connect(container_name, host, int(port), proto="udp"))
        threats = wait_for_monitor_command_threats(coi_binary, container_name, DESTINATION)
        assert len(threats) == 1, f"want one threat about {DESTINATION}, got {threats}"
        assert threats[0].get("level") == "warning", threats
        assert "rejected by the firewall" in threats[0].get("description", ""), threats
