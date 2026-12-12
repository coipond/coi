"""Test for coi shell - a socket in a network namespace no process is in is
flagged.

Tests that:
1. A process that opens a UDP socket to a common C2 port (1234, HIGH) in a new
   network namespace and then returns to the container's namespace with
   setns() keeps the socket.
2. The monitor flags that socket at HIGH, although no thread is in its
   namespace any more.

Flow: the holder saves an fd of its own namespace, unshares a new one, opens
the socket there, setns() back and closes the saved fd, so only the socket
keeps the new namespace alive. The new namespace gets the target address on
its loopback device, so the socket connects without a veth; connected UDP
sends nothing."""

from support.monitoring import (
    get_threat_events,
    hold_script,
    monitored_shell,
    poll_network_threats,
)

SLOT = 86

CONFIG = """
[network]
mode = "open"

[monitoring]
enabled = true
auto_pause_on_high = false
auto_kill_on_critical = false
poll_interval_sec = 1
file_read_threshold_mb = 500
file_read_rate_mb_per_sec = 1000
"""

HOLD = """
import os
import subprocess
import sys
import time
from socket import AF_INET, SOCK_DGRAM, socket

host = sys.argv[1]

own = os.open("/proc/self/ns/net", os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
subprocess.run(["ip", "addr", "add", host + "/32", "dev", "lo"], check=True)
s = socket(AF_INET, SOCK_DGRAM)
s.connect((host, 1234))
os.setns(own, os.CLONE_NEWNET)
os.close(own)
time.sleep(90)
"""

HOST = "203.0.113.9"


def test_setns_socket_netns_connection_flagged(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, CONFIG) as (container_name, holders):
        # === Phase 1: hold a socket in a namespace no process is in ===
        holders.append(hold_script(container_name, HOLD, HOST))

        # === Phase 2: the monitor flags it ===
        threats = poll_network_threats(container_name, match=f"{HOST}:1234")
        assert holders[0].poll() is None, "the holder must keep its socket open"
        assert threats, (
            "a C2-port socket in a network namespace that only the socket keeps "
            f"alive must be flagged; threat events: {get_threat_events(container_name)}"
        )
        assert all(t.get("level") == "high" for t in threats), threats
