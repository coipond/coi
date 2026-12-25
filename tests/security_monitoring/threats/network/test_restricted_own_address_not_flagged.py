"""Test for coi shell - restricted mode: a connection to the container's own
eth0 address is not flagged.

Tests that:
- a TCP connection to a service the container listens for on its own eth0
  address (a published Docker port opened through `hostname -I`) raises no
  threat and does not pause the container, once the monitor has seen it in
  five snapshots;
- beside it, a connected UDP socket to another address of the same subnet is
  still flagged as a private address, by the session monitor and by
  `coi monitor`."""

import time

from support.helpers import container_ipv4
from support.monitoring import (
    assert_established,
    get_container_state,
    get_threat_events,
    hold_connect,
    hold_script,
    monitored_shell,
    network_snapshots,
    wait_for_monitor_command_threats,
    wait_for_threats,
)

SLOT = 88
PORT = 8000

_CONFIG = """
[network]
mode = "restricted"

[monitoring]
enabled = true
auto_pause_on_high = true
auto_kill_on_critical = false
poll_interval_sec = 1
file_read_threshold_mb = 500
file_read_rate_mb_per_sec = 1000

[monitoring.nft]
enabled = false
"""

HOLD_OWN = """
import sys, time
from socket import AF_INET, SOCK_STREAM, create_connection, socket

own, port = sys.argv[1], int(sys.argv[2])
srv = socket(AF_INET, SOCK_STREAM)
srv.bind((own, port))
srv.listen(1)
client = create_connection((own, port))
accepted, _ = srv.accept()
time.sleep(300)
"""


def test_restricted_own_address_not_flagged(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, _CONFIG) as (container_name, holders):
        own = container_ipv4(container_name)
        assert own, "the container must have an eth0 IPv4 address"
        target = f"{own}:{PORT}"

        # === Phase 1: a service on the container's own address, connected to ===
        holders.append(hold_script(container_name, HOLD_OWN, own, str(PORT)))
        assert_established(container_name, holders[-1], own, PORT)

        # === Phase 2: the monitor sees the socket and flags nothing ===
        seen = 0
        deadline = time.monotonic() + 60
        while seen < 5 and time.monotonic() < deadline:
            seen = sum(1 for remotes in network_snapshots(container_name) if target in remotes)
            time.sleep(2)
        assert seen >= 5, (
            f"the monitor must have seen {target} in 5 snapshots, saw it in {seen}; "
            f"threat events: {get_threat_events(container_name)}"
        )
        assert get_container_state(container_name) == "Running", (
            f"a connection to the container's own address must not pause it; "
            f"threat events: {get_threat_events(container_name)}"
        )
        flagged = [
            e
            for e in get_threat_events(container_name)
            if f"to {target}: " in e.get("description", "")
        ]
        # The connection was proven established in Phase 1 only: prove it again
        # at the read, or the assert below passes vacuously on a dead holder.
        assert_established(container_name, holders[0], own, PORT)
        assert not flagged, f"{target} must not be flagged, got: {flagged}"

        # === Phase 3: control — another address of the same subnet is flagged ===
        subnet = own.rsplit(".", 1)[0]
        control = f"{subnet}.253" if own.endswith(".254") else f"{subnet}.254"
        holders.append(hold_connect(container_name, control, 9, proto="udp"))
        threats = wait_for_threats(
            container_name,
            lambda e: (
                f"{control}:9" in e.get("description", "")
                and "Private address" in e.get("description", "")
            ),
        )
        assert threats, (
            f"{control}:9 must be flagged as a private address; "
            f"threat events: {get_threat_events(container_name)}"
        )
        monitor_threats = wait_for_monitor_command_threats(
            coi_binary, container_name, f"{control}:9"
        )
        assert monitor_threats, f"`coi monitor` must flag {control}:9"
        assert all("Private address" in t.get("description", "") for t in monitor_threats)
        assert not wait_for_monitor_command_threats(
            coi_binary, container_name, target, max_wait=0
        ), f"`coi monitor` must not flag {target}"
        assert_established(container_name, holders[0], own, PORT)
