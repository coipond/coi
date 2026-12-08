"""Test for coi monitor - a private address in restricted mode.

Tests that:
- `coi monitor --format json` in restricted mode flags a connected UDP socket
  to a private address on a port no check but the private-address one flags,
  as the session monitor does."""

from support.monitoring import (
    hold_connect,
    monitored_shell,
    wait_for_monitor_command_threats,
)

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


def test_monitor_command_private_address(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, _CONFIG) as (container_name, holders):
        host, port = DESTINATION.split(":")
        holders.append(hold_connect(container_name, host, int(port), proto="udp"))
        threats = wait_for_monitor_command_threats(coi_binary, container_name, DESTINATION)
        assert len(threats) == 1, f"want one threat about {DESTINATION}, got {threats}"
        assert "Private address" in threats[0].get("description", ""), threats
