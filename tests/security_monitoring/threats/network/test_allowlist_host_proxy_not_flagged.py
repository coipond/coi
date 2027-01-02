"""Test for coi security monitoring - a host-side proxy allowed in allowlist mode.

Tests that:
- an ESTABLISHED connection to the bridge gateway on a port an allowed_domains
  entry opens (the host-side credential proxy of the wiki) raises no threat
  and does not pause the container, although the forward chain rejects the
  private range first: the input chain accepts it and decides the verdict;
- a private LAN address outside the allowlist is still flagged while that
  connection is open (the control proving the monitor polled)."""

import contextlib
import socket
import subprocess
import sys

from support.helpers import HOLDING_LISTENER, free_host_port, wait_for
from support.monitoring import (
    assert_established,
    get_container_state,
    get_threat_events,
    hold_connect,
    monitored_shell,
    wait_for_threats,
)
from support.project_allowlist import host_gateway

SLOT = 90


def _start_listener(port):
    """Start the host's holding listener and wait until it answers."""
    proc = subprocess.Popen(
        [sys.executable, "-c", HOLDING_LISTENER, str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    def answers():
        with contextlib.suppress(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        return False

    if not wait_for(answers, timeout=10, poll_interval=0.2):
        proc.terminate()
        raise RuntimeError(f"listener on :{port} did not come up")
    return proc


def test_allowlist_host_proxy_not_flagged(test_workspace, coi_binary):
    gw = host_gateway()
    port = free_host_port(gw)
    config = f"""
[network]
mode = "allowlist"
allowed_domains = ["{gw}:{port}"]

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
    listener = _start_listener(port)
    try:
        with monitored_shell(test_workspace, coi_binary, SLOT, config) as (container_name, holders):
            # seconds must exceed the control waits below, or the re-check at
            # the final read fails on a slow runner when nothing is wrong.
            holder = hold_connect(container_name, gw, port, seconds=330)
            holders.append(holder)
            assert_established(container_name, holder, gw, port)
            # A control the monitors must flag: a private LAN address outside
            # the allowlist, rejected by the forward chain (UDP: a connected
            # UDP socket stays in the table for the process monitor). This
            # proves the monitor polled while the proxy connection was open.
            control = "10.10.10.10"
            holders.append(hold_connect(container_name, control, 8080, proto="udp"))
            assert wait_for_threats(
                container_name,
                lambda e: f"Connection to {control}:8080:" in e.get("description", ""),
            ), f"the monitor must flag {control}:8080; events: {get_threat_events(container_name)}"
            # The connection was proven open at the start only: prove it again
            # at the read, or the assert below passes vacuously on a dead holder.
            assert_established(container_name, holder, gw, port)
            flagged = [
                e
                for e in get_threat_events(container_name)
                if f"{gw}:{port}" in e.get("description", "")
            ]
            assert not flagged, f"{gw}:{port} is the allowed host proxy, got: {flagged}"
            assert get_container_state(container_name) == "Running", (
                f"the allowed proxy connection must not pause the container; "
                f"threat events: {get_threat_events(container_name)}"
            )
    finally:
        listener.terminate()
        listener.wait(timeout=10)
