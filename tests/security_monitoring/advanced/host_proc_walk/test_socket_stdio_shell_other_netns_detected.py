"""Test for coi shell - a shell whose stdio TCP socket lives in another network
namespace is flagged like one whose socket is in its own.

Tests that:
- an `sh` exec'd with fds 0 and 1 on an ESTABLISHED TCP socket, after the holder
  moved into a new network namespace (what `unshare -n` does), so the socket
  lives in a namespace the shell is no longer in, raises a CRITICAL reverse-shell
  threat within the poll window."""

from support.monitoring import (
    assert_tcp_state,
    get_threat_events,
    hold_script,
    monitored_shell,
    wait_for_threats,
)

SLOT = 87
PORT = 47071

# Kill off, so the container stays up for the audit log check; the threat is
# audited either way.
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

_LISTEN = """
import sys, time
from socket import socket
srv = socket()
srv.bind(("127.0.0.1", int(sys.argv[1])))
srv.listen(4)
conns = []
deadline = time.monotonic() + 120
while time.monotonic() < deadline:
    conns.append(srv.accept()[0])
"""

# Connect, put the socket on fds 0 and 1, then move into a new network
# namespace: the socket stays in the one the shell leaves. sh's argv is "sh".
_OTHER_NETNS_SOCKET_SHELL = """
import os, sys
from socket import create_connection
s = create_connection(("127.0.0.1", int(sys.argv[1])))
os.dup2(s.fileno(), 0)
os.dup2(s.fileno(), 1)
os.unshare(os.CLONE_NEWNET)
os.execvp("sh", ["sh"])
"""


def _is_socket_shell(event):
    if event.get("title") != "Reverse shell detected":
        return False
    return "shell stdio on tcp socket" in event.get("description", "")


def test_socket_stdio_shell_other_netns_detected(test_workspace, coi_binary):
    with monitored_shell(test_workspace, coi_binary, SLOT, CONFIG) as (container_name, holders):
        holders.append(hold_script(container_name, _LISTEN, str(PORT)))
        assert_tcp_state(container_name, "127.0.0.1", PORT, "listening")

        socket_shell = hold_script(container_name, _OTHER_NETNS_SOCKET_SHELL, str(PORT))
        holders.append(socket_shell)
        found = wait_for_threats(container_name, _is_socket_shell, max_wait=30)
        assert socket_shell.poll() is None, f"the socket shell exited ({socket_shell.returncode})"
        assert found, (
            "no reverse-shell threat for sh on a TCP socket of another network "
            f"namespace; threats: {get_threat_events(container_name)}"
        )
        assert all(e.get("level") == "critical" for e in found), found
