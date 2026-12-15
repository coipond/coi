"""
Test for coi hosts - a kept entry is cleared at the next session setup after a partial remove.

Tests that:
1. `coi hosts add` (LAN IP with --ports, allowlist mode) writes the
   /etc/hosts line for both hostnames and shows in `coi hosts list`
2. `coi hosts remove` drops one hostname while the kept one still resolves
3. after stop and a `coi shell` restart the kept hostname is gone too: no
   resolve, no /etc/hosts line, an empty list, and no forward accept on the
   old or the new IP
"""

import subprocess
import time

from support.helpers import (
    container_ipv4,
    exec_in,
    forward_accept_rules,
    getent_hosts,
    start_background_shell,
    wait_for_firewall_rules,
    wait_for_incus_status,
    write_trusted_coi_config,
)

LAN_IP = "192.168.208.20"
HOST = "git.lan"
KEPT = "kept.lan"


def test_network_hosts_remove_not_restored(coi_binary, workspace_dir, cleanup_containers):
    """Removing one of two hostnames leaves the other in the block; the next setup clears it.

    Flow:
    1. Start a persistent allowlist session and add a LAN host with two names
    2. Check both names resolve and the accept is in place
    3. Remove one name and check the kept one still resolves
    4. Stop the container
    5. Restart via `coi shell` and check the kept name is gone on both IPs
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

    # === Phase 2: Add a LAN host with two names and check it is live ===

    added = subprocess.run(
        [coi_binary, "hosts", "add", name, LAN_IP, HOST, KEPT, "--ports", "443"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert added.returncode == 0, f"coi hosts add should succeed: {added.stderr}"
    assert forward_accept_rules(ip, LAN_IP), (
        f"hosts add should install an accept to {LAN_IP} for {ip}"
    )
    for host in (HOST, KEPT):
        status, out = getent_hosts(coi_binary, name, host)
        assert status == 0 and LAN_IP in out, f"{host} should resolve to {LAN_IP}. Got:\n{out}"
    listed = subprocess.run(
        [coi_binary, "hosts", "list", name],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    list_out = listed.stdout + listed.stderr
    assert HOST in list_out and KEPT in list_out, (
        f"hosts list should show both names. Got:\n{list_out}"
    )

    # === Phase 3: Remove one name; the kept one stays ===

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
    status, out = getent_hosts(coi_binary, name, HOST)
    assert status == 2, f"{HOST} must not resolve after remove. Got:\n{out}"
    status, out = getent_hosts(coi_binary, name, KEPT)
    assert status == 0 and LAN_IP in out, f"{KEPT} must still resolve after remove. Got:\n{out}"
    listed = subprocess.run(
        [coi_binary, "hosts", "list", name],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    list_out = listed.stdout + listed.stderr
    assert HOST not in list_out and KEPT in list_out, (
        f"hosts list must show only {KEPT} after remove. Got:\n{list_out}"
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

    # === Phase 5: The restart clears the kept entry too ===

    again, _ = start_background_shell(coi_binary, workspace_dir, env, timeout=90)
    assert again == name, f"expected the persistent container {name} to be reused, got {again}"
    assert wait_for_firewall_rules(name), f"firewall rules for {name} did not appear in time"
    new_ip = container_ipv4(name)
    assert new_ip, f"{name} has no IPv4 address after the restart"

    # Setup clears the kept entry after its first firewall rules appear, so
    # poll for the cleared state; nothing re-adds it. DHCP can hand out a
    # different address, so neither the old nor the new IP may hold an accept.
    deadline = time.monotonic() + 30
    while True:
        status, out = getent_hosts(coi_binary, name, KEPT)
        accepts = forward_accept_rules(ip, LAN_IP) + forward_accept_rules(new_ip, LAN_IP)
        if (status == 2 and not accepts) or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert status == 2, f"{KEPT} must not resolve after the restart. Got:\n{out}"
    assert not accepts, (
        f"no accept to {LAN_IP} may return after the restart "
        f"(old {ip}, new {new_ip}):\n" + "\n".join(accepts)
    )
    rc, hosts = exec_in(coi_binary, name, "cat /etc/hosts")
    assert rc == 0, f"could not read /etc/hosts: {hosts}"
    assert HOST not in hosts and KEPT not in hosts, (
        f"/etc/hosts must hold no {HOST} or {KEPT} line. Got:\n{hosts}"
    )
    listed = subprocess.run(
        [coi_binary, "hosts", "list", name],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    list_out = listed.stdout + listed.stderr
    assert HOST not in list_out and KEPT not in list_out, (
        f"hosts list must be empty after the restart. Got:\n{list_out}"
    )
