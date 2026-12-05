"""A connection from a network namespace that only one thread of a process
is in is flagged.

The holder's main thread stays in the container's namespace; a second thread
moves into a new network namespace and opens a UDP socket to a common C2 port
(1234, HIGH). /proc/<pid>/net shows only the main thread's namespace, so the
monitor must read the namespace of each thread.

The new namespace gets the target address on its loopback device, so the
socket connects without a veth; connected UDP sends nothing."""

from support.monitoring import (
    get_threat_events,
    hold_script,
    monitored_shell,
    poll_network_threats,
)

SLOT = 79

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
import threading
import time
from socket import AF_INET, SOCK_DGRAM, socket

host = sys.argv[1]


def hold():
    os.unshare(os.CLONE_NEWNET)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", host + "/32", "dev", "lo"], check=True)
    s = socket(AF_INET, SOCK_DGRAM)
    s.connect((host, 1234))
    time.sleep(90)


threading.Thread(target=hold, daemon=True).start()
time.sleep(90)
"""

HOST = "203.0.113.9"


def test_thread_netns_connection_flagged(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, CONFIG) as (container_name, holders):
        holders.append(hold_script(container_name, HOLD, HOST))

        threats = poll_network_threats(container_name, match=f"{HOST}:1234")
        assert holders[0].poll() is None, "the thread's socket must hold"
        assert threats, (
            "a C2-port socket in a network namespace of a non-leader thread must be "
            f"flagged; threat events: {get_threat_events(container_name)}"
        )
        assert all(t.get("level") == "high" for t in threats), threats
