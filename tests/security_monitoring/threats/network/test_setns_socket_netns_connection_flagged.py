"""Test for coi shell - a socket in a network namespace no thread is in is
flagged.

Tests that:
1. A process that opens a UDP socket to a common C2 port (1234, HIGH) in a new
   network namespace and then returns to the container's namespace with
   setns() keeps the socket.
2. The monitor flags that socket at HIGH, although no thread is in its
   namespace any more, while the same process holds 2000 unbound sockets on
   lower fds, closes and reopens 50 lower fds in a loop, and has a thread in a
   third network namespace.
3. Each of the next 10 monitor snapshots after the first flag holds that
   socket: a scan that misses it on some polls fails.

Flow: the holder opens the fds to churn and the unbound sockets first, saves
an fd of its own namespace, unshares a new one, opens the socket there,
setns() back and closes the saved fd, so only the socket keeps the new
namespace alive. Then a thread moves into a third namespace with a bound
socket and another thread churns the low fds. The new namespace gets the
target address on its loopback device, so the socket connects without a veth;
connected UDP sends nothing."""

import time

from support.monitoring import (
    get_threat_events,
    hold_script,
    monitored_shell,
    network_snapshots,
    poll_network_threats,
)

SLOT = 86
SNAPSHOTS = 10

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
import resource
import subprocess
import sys
import threading
import time
from socket import AF_INET, SOCK_DGRAM, socket

host = sys.argv[1]

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 4096), hard))
churn = [os.open("/dev/null", os.O_RDONLY) for _ in range(50)]
unbound = [socket(AF_INET, SOCK_DGRAM) for _ in range(2000)]

own = os.open("/proc/self/ns/net", os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
subprocess.run(["ip", "addr", "add", host + "/32", "dev", "lo"], check=True)
s = socket(AF_INET, SOCK_DGRAM)
s.connect((host, 1234))
os.setns(own, os.CLONE_NEWNET)
os.close(own)


ready = threading.Event()


def third_namespace():
    os.unshare(os.CLONE_NEWNET)
    t = socket(AF_INET, SOCK_DGRAM)
    t.bind(("0.0.0.0", 0))
    ready.set()
    time.sleep(120)


def reopen():
    while True:
        for fd in churn:
            os.close(fd)
        for fd in churn:
            os.open("/dev/null", os.O_RDONLY)


threading.Thread(target=third_namespace, daemon=True).start()
ready.wait()
threading.Thread(target=reopen, daemon=True).start()
time.sleep(120)
"""

HOST = "203.0.113.9"


def test_setns_socket_netns_connection_flagged(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, CONFIG) as (container_name, holders):
        # === Phase 1: hold a socket in a namespace no thread is in ===
        holders.append(hold_script(container_name, HOLD, HOST))

        # === Phase 2: the monitor flags it ===
        threats = poll_network_threats(container_name, match=f"{HOST}:1234")
        assert holders[0].poll() is None, "the holder must keep its socket open"
        assert threats, (
            "a C2-port socket in a network namespace that only the socket keeps "
            f"alive must be flagged; threat events: {get_threat_events(container_name)}"
        )
        assert all(t.get("level") == "high" for t in threats), threats

        # === Phase 3: every later snapshot holds the socket ===
        start = len(network_snapshots(container_name))
        deadline = time.monotonic() + 40
        while len(network_snapshots(container_name)) < start + SNAPSHOTS:
            assert time.monotonic() < deadline, "the monitor stopped writing snapshots"
            time.sleep(1)
        later = network_snapshots(container_name)[start : start + SNAPSHOTS]
        assert holders[0].poll() is None, "the holder must keep its socket open"
        missed = [i for i, remotes in enumerate(later) if f"{HOST}:1234" not in remotes]
        assert not missed, (
            f"snapshots {missed} of {SNAPSHOTS} after the first flag lack the "
            "hidden socket: the scan misses it on some polls"
        )
