"""
Test for coi hosts - a removed entry is not restored by the next session setup.

Tests that:
1. `coi hosts add` (LAN IP with --ports, allowlist mode) writes the
   /etc/hosts line and shows in `coi hosts list`
2. `coi hosts remove` drops the line and the list entry while the session runs
3. after stop and a `coi shell` restart of the persistent container the entry
   stays gone: no resolve, and no forward accept on the old or the new IP
"""

import subprocess
import time

from support.helpers import (
    container_ipv4,
    exec_in,
    forward_accept_rules,
    start_background_shell,
    wait_for_firewall_rules,
    wait_for_incus_status,
    write_trusted_coi_config,
)

LAN_IP = "192.168.208.20"
HOST = "git.lan"


def test_network_hosts_remove_not_restored(coi_binary, workspace_dir, cleanup_containers):
    """`coi hosts remove` empties the block for good: the next setup keeps it empty.

    Flow:
    1. Start a persistent allowlist session and add a LAN host with --ports
    2. Check the entry is live: it resolves and shows in list
    3. Remove it and check it is gone while the session runs
    4. Stop the container
    5. Restart via `coi shell` and check the entry stays gone
    """
    # Persistent so the stopped container stays for the restart; allowlist so
    # the entry needs --ports and its accept is a forward rule we can see.
    env = write_trusted_coi_config(
        "[container]\npersistent = true\n"
        '[network]\nmode = "allowlist"\nallowed_domains = ["1.1.1.1/32"]\n'
    )

    # === Phase 1: Start the persistent allowlist session ===

    name, _ = start_background_shell(coi_binary, workspace_dir, env, timeout=90)
    assert wait_for_firewall_rules(name), f"firewall rules for {name} did not appear in time"
    ip = container_ipv4(name)
    assert ip, f"{name} has no IPv4 address"

    # === Phase 2: Add a LAN host entry and check it is live ===

    added = subprocess.run(
        [coi_binary, "hosts", "add", name, LAN_IP, HOST, "--ports", "443"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert added.returncode == 0, f"coi hosts add should succeed: {added.stderr}"
    assert forward_accept_rules(ip, LAN_IP), (
        f"hosts add should install an accept to {LAN_IP} for {ip}"
    )
    rc, out = exec_in(coi_binary, name, f"getent hosts {HOST}")
    assert rc == 0 and LAN_IP in out, f"{HOST} should resolve to {LAN_IP}. Got:\n{out}"
    listed = subprocess.run(
        [coi_binary, "hosts", "list", name],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert HOST in listed.stdout + listed.stderr, (
        f"hosts list should show {HOST}. Got:\n{listed.stdout}{listed.stderr}"
    )

    # === Phase 3: Remove drops the line and the list entry ===

    # `coi hosts remove` drops the /etc/hosts line only: the accept it opened
    # stays until the session ends, so it is not asserted here.
    removed = subprocess.run(
        [coi_binary, "hosts", "remove", name, HOST],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert removed.returncode == 0, f"coi hosts remove should succeed: {removed.stderr}"
    rc, out = exec_in(coi_binary, name, f"getent hosts {HOST}")
    assert rc != 0, f"{HOST} must not resolve after remove. Got:\n{out}"
    listed = subprocess.run(
        [coi_binary, "hosts", "list", name],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert HOST not in listed.stdout + listed.stderr, (
        f"hosts list must not show {HOST} after remove. Got:\n{listed.stdout}{listed.stderr}"
    )

    # === Phase 4: Stop the container ===

    stopped = subprocess.run(
        [coi_binary, "container", "stop", name, "--force"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert stopped.returncode == 0, f"container stop failed: {stopped.stderr}"
    assert wait_for_incus_status(name, "STOPPED") == "STOPPED", (
        f"{name} should be STOPPED after a forced stop"
    )

    # === Phase 5: The restart keeps the entry gone ===

    again, _ = start_background_shell(coi_binary, workspace_dir, env, timeout=90)
    assert again == name, f"expected the persistent container {name} to be reused, got {again}"
    assert wait_for_firewall_rules(name), f"firewall rules for {name} did not appear in time"
    new_ip = container_ipv4(name)
    assert new_ip, f"{name} has no IPv4 address after the restart"

    # Stop removes the accept asynchronously, and DHCP can hand out a
    # different address, so poll until neither the old nor the new IP holds
    # an accept and the name stays unresolved; nothing re-adds the entry.
    deadline = time.monotonic() + 30
    while True:
        rc, out = exec_in(coi_binary, name, f"getent hosts {HOST}")
        accepts = forward_accept_rules(ip, LAN_IP) + forward_accept_rules(new_ip, LAN_IP)
        if (rc != 0 and not accepts) or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert rc != 0, f"{HOST} must not resolve after the restart. Got:\n{out}"
    assert not accepts, (
        f"no accept to {LAN_IP} may return after the restart "
        f"(old {ip}, new {new_ip}):\n" + "\n".join(accepts)
    )
