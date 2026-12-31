"""
Test for coi container start - starting a frozen container re-applies a missing policy.

Tests that:
- a frozen coi container whose `coi-<ip>` forward rules were removed (the
  kept-after-failed-save state) starts with the rules re-applied
- `coi container start <name>` still reports the start and the container runs

Flow:
  launch a container and read its IPv4 while it runs; pause it; delete its
  forward rules; `coi container start <name>`; the forward rules are back
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    container_forward_rules,
    container_ipv4,
    incus_status,
    run_coi_command,
    sudo_run,
    wait_for_incus_status,
)


def test_start_frozen_reapplies_policy(coi_binary, cleanup_containers, workspace_dir):
    name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: a running container with its policy ===

    result = run_coi_command(coi_binary, "container", "launch", "coi-default", name)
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

    # === Phase 3: start ===

    result = run_coi_command(coi_binary, "container", "start", name)
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"coi container start failed:\n{output}"
    assert f"Container {name} started" in output, output
    assert wait_for_incus_status(name, "RUNNING", timeout=30) == "RUNNING"

    # === Phase 4: the policy is back ===

    assert container_forward_rules(ip), f"the forward policy of {ip} was not re-applied by start"
