"""
Test for coi hosts - runtime entries are cleared at the next session setup.

Tests that:
1. `coi hosts add` (LAN IP with --ports, allowlist mode) writes the
   /etc/hosts line, installs its forward accept, and shows in `coi hosts list`
2. stopping the container removes the forward accept
3. after a restart of the persistent container — by `coi shell` or by
   `coi container start` — the entry is gone: no /etc/hosts line, no resolve,
   no forward accept on the old or the new IP, and no `coi hosts list` entry
"""

import subprocess
import time

import pytest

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


@pytest.mark.parametrize("restart", ["shell", "container-start"])
def test_network_hosts_cleared_after_restart(
    coi_binary, workspace_dir, cleanup_containers, restart
):
    """A runtime host entry does not survive a stop plus the next session setup.

    Flow:
    1. Start a persistent allowlist session and add a LAN host with --ports
    2. Check the entry is live: it resolves, holds an accept, shows in list
    3. Stop the container and wait for the accept to go
    4. Restart the same container via `coi shell` or `coi container start`
    5. Check the entry is gone on the old and the new IP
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

    # === Phase 3: Stop removes the accept ===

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
    deadline = time.monotonic() + 20
    accepts = forward_accept_rules(ip, LAN_IP)
    while accepts and time.monotonic() < deadline:
        time.sleep(0.5)
        accepts = forward_accept_rules(ip, LAN_IP)
    assert not accepts, f"the accept to {LAN_IP} must not survive the stop:\n{accepts}"

    # === Phase 4: Restart the persistent container ===

    if restart == "shell":
        again, _ = start_background_shell(coi_binary, workspace_dir, env, timeout=90)
        assert again == name, f"expected the persistent container {name} to be reused, got {again}"
    else:
        started = subprocess.run(
            [coi_binary, "container", "start", name],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        assert started.returncode == 0, f"container start failed: {started.stderr}"
    assert wait_for_firewall_rules(name), f"firewall rules for {name} did not appear in time"
    new_ip = container_ipv4(name)
    assert new_ip, f"{name} has no IPv4 address after the restart"

    # === Phase 5: The entry is gone after the restart ===

    # Setup clears the entry after its first firewall rules appear, so poll for
    # the cleared state; nothing re-adds it. DHCP can hand out a different
    # address, so neither the old nor the new IP may hold an accept.
    deadline = time.monotonic() + 30
    while True:
        rc, out = exec_in(coi_binary, name, f"getent hosts {HOST}")
        accepts = forward_accept_rules(ip, LAN_IP) + forward_accept_rules(new_ip, LAN_IP)
        if (rc == 2 and not accepts) or time.monotonic() > deadline:
            break
        time.sleep(1)
    # getent exits 2 on no match; a failed coi container exec exits 1, 3 or 4.
    assert rc == 2, f"{HOST} must not resolve after the restart. Got:\n{out}"
    assert not accepts, (
        f"no accept to {LAN_IP} may return after the restart "
        f"(old {ip}, new {new_ip}):\n" + "\n".join(accepts)
    )
    rc, out = exec_in(coi_binary, name, f"grep -c '{HOST}' /etc/hosts")
    assert out.strip() == "0", f"/etc/hosts must hold no {HOST} line. Got:\n{out}"
    listed = subprocess.run(
        [coi_binary, "hosts", "list", name],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert HOST not in listed.stdout + listed.stderr, (
        f"hosts list must not show {HOST} after the restart. Got:\n{listed.stdout}{listed.stderr}"
    )
