"""
Test for coi container start - starting a frozen container under its policy.

Tests that:
- a frozen coi container whose `coi-<ip>` forward rules were removed (the
  kept-after-failed-save state) starts under the policy its session saved,
  not the caller's config: a caller in `open` mode still gets the saved
  restricted rules back
- with no saved policy and no rules to verify, `coi container start <name>`
  refuses: the container stays frozen and the command exits non-zero

Flow:
  launch a container and read its IPv4 while it runs; pause it; delete its
  forward rules; start with a caller config in `open` mode; the saved
  restricted rules are back and the container runs; pause it again; delete
  the rules and the saved policy; start again; the refusal leaves it frozen
  with no rules
"""

import os
import subprocess

from support.helpers import (
    calculate_container_name,
    container_forward_rules,
    container_ipv4,
    incus_status,
    run_coi_command,
    sudo_run,
    wait_for_incus_status,
    write_trusted_coi_config,
)


def test_start_frozen_reapplies_policy(coi_binary, cleanup_containers, workspace_dir):
    name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: a running container with its policy ===

    # Pin the launch policy to restricted through the trusted scope: a global
    # config (CI's opens the network) must not decide the saved policy, and
    # the assertions below hold only for a restricted policy.
    launch_env = write_trusted_coi_config('[network]\nmode = "restricted"\n')
    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", name],
        capture_output=True,
        text=True,
        env=launch_env,
        timeout=60,
    )
    assert result.returncode == 0, f"launch failed: {result.stderr}"
    ip = container_ipv4(name)
    assert ip, f"no IPv4 reported for {name}"
    assert container_forward_rules(ip), "the launch applied no forward policy"

    # === Phase 2: frozen with the policy removed (the kept-after-failed-save state) ===

    result = subprocess.run(["incus", "pause", name], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, f"incus pause failed: {result.stderr}"
    assert incus_status(name) == "FROZEN"
    for handle, _ in container_forward_rules(ip):
        sudo_run("nft", "delete", "rule", "ip", "coi", "forward", "handle", str(handle))
    assert not container_forward_rules(ip), "the forward rules were not removed"

    # === Phase 3: start with a caller config in another mode ===

    # The policy that goes back up is the one the session saved (restricted),
    # not the caller's `open` one: open mode accepts everything public and
    # rejects only the cloud metadata endpoint, so the private-range reject
    # is in the rules only under the saved restricted policy.
    env = write_trusted_coi_config('[network]\nmode = "open"\n')
    result = subprocess.run(
        [coi_binary, "container", "start", name],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"coi container start failed:\n{output}"
    assert f"Container {name} started" in output, output
    assert wait_for_incus_status(name, "RUNNING", timeout=30) == "RUNNING"
    rules = [text for _, text in container_forward_rules(ip)]
    assert any("ip daddr 10.0.0.0/8" in text for text in rules), (
        f"the saved restricted policy of {ip} was not re-applied by start; rules: {rules}"
    )

    # === Phase 4: no saved policy and no rules to verify: the start refuses ===

    result = subprocess.run(["incus", "pause", name], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, f"incus pause failed: {result.stderr}"
    assert incus_status(name) == "FROZEN"
    for handle, _ in container_forward_rules(ip):
        sudo_run("nft", "delete", "rule", "ip", "coi", "forward", "handle", str(handle))
    assert not container_forward_rules(ip), "the forward rules were not removed"
    saved_policy = os.path.expanduser(f"~/.coi/run/{name}.supervisor.json")
    os.remove(saved_policy)

    result = run_coi_command(coi_binary, "container", "start", name)
    output = result.stdout + result.stderr
    assert result.returncode != 0, f"start without a saved policy or rules should refuse:\n{output}"
    assert "no saved network policy" in output, output
    assert incus_status(name) == "FROZEN", "the refused container must stay frozen"
    assert not container_forward_rules(ip), "the refusal must not install any forward rules"
