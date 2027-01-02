"""Test for coi security monitoring - the host reaching a service in the container.

Tests that:
- a connection the host opens into a listening port of the container (the
  documented "Accessing Services from the Host") raises no threat in restricted
  mode and does not pause the container: the socket's remote address is the
  gateway, and a TCP connection past its handshake got through the input chain;
- a private address outside the host is still flagged while that connection is
  open (the control proving the monitor polled)."""

import socket

from support.helpers import container_ipv4
from support.monitoring import (
    get_container_state,
    get_threat_events,
    hold_connect,
    monitored_shell,
    wait_for_threats,
)
from support.siblings import LISTEN_PORT, coi_exec, gateway, serve

SLOT = 91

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


def test_restricted_host_connects_in_not_flagged(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, _CONFIG) as (container_name, holders):
        gw = gateway(coi_binary, container_name)
        serve(lambda argv: coi_exec(coi_binary, container_name, argv), container_name)
        ip = container_ipv4(container_name)
        assert ip, f"{container_name} has no IPv4 for the host to reach"
        # The host opens a connection into the container and holds it open: the
        # container's socket reads <container>:8099 -> <gateway>:<ephemeral>,
        # ESTABLISHED (asking for the page would make the server close its side
        # and leave FIN_WAIT2).
        inbound = socket.create_connection((ip, LISTEN_PORT), timeout=10)
        try:
            # A control the monitor must flag: proves it polled while the
            # inbound connection was open.
            control = "10.10.10.10"
            holders.append(hold_connect(container_name, control, 8080, proto="udp"))
            assert wait_for_threats(
                container_name,
                lambda e: f"Connection to {control}:8080:" in e.get("description", ""),
            ), f"the monitor must flag {control}:8080; events: {get_threat_events(container_name)}"
            flagged = [
                e for e in get_threat_events(container_name) if f"{gw}:" in e.get("description", "")
            ]
            assert not flagged, f"the host reaching the container is not a threat, got: {flagged}"
            assert get_container_state(container_name) == "Running", (
                f"an inbound connection must not pause the container; "
                f"threat events: {get_threat_events(container_name)}"
            )
        finally:
            inbound.close()
