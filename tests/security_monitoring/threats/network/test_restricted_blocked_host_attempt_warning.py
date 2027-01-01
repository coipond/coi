"""Test for coi security monitoring - a blocked attempt to the host.

Tests that:
- a UDP attempt to the bridge gateway on a suspicious port, which the host's
  input chain rejects, is a WARNING marked "rejected by the firewall" in the
  session monitor and in `coi monitor`, not a HIGH that pauses the container:
  for addresses of the host the verdict reads the input chain, as it reads the
  forward chain for every other destination;
- the same on a port that is not suspicious: the old forward-only verdict raised
  nothing there, the input verdict rates the rejected attempt like any other
  blocked address."""

from support.monitoring import (
    get_threat_events,
    hold_connect,
    monitored_shell,
    wait_for_monitor_command_threats,
    wait_for_threats,
)
from support.siblings import gateway

SLOT = 89

_CONFIG = """
[network]
mode = "restricted"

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


def test_restricted_blocked_host_attempt_warning(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, _CONFIG) as (container_name, holders):
        gw = gateway(coi_binary, container_name)
        dest = f"{gw}:8080"
        # A connected UDP socket stays in /proc/net/udp; a rejected TCP
        # connect is gone before the monitor reads the table.
        holders.append(hold_connect(container_name, gw, 8080, proto="udp"))
        found = wait_for_threats(container_name, lambda e: dest in e.get("description", ""))
        assert found, f"no threat about {dest}; events: {get_threat_events(container_name)}"
        assert found[0].get("level") == "warning", found
        assert "rejected by the firewall" in found[0].get("description", ""), found
        # `coi monitor` shares the verdict: the same destination, the same WARNING.
        mon = wait_for_monitor_command_threats(coi_binary, container_name, dest)
        assert mon, f"coi monitor reported no threat about {dest}"
        assert mon[0].get("level") == "warning", mon
        assert "rejected by the firewall" in mon[0].get("description", ""), mon
        # A port that is not suspicious: the old forward-only verdict raised
        # nothing here (the forward gateway accept exempted the host); the
        # input verdict rates this rejected attempt like any other blocked one.
        plain = f"{gw}:3000"
        holders.append(hold_connect(container_name, gw, 3000, proto="udp"))
        found = wait_for_threats(container_name, lambda e: plain in e.get("description", ""))
        assert found, f"no threat about {plain}; events: {get_threat_events(container_name)}"
        assert found[0].get("level") == "warning", found
        assert "rejected by the firewall" in found[0].get("description", ""), found
