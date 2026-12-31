"""
Test for coi container start - it re-points the SSH agent device at the relay.

A container started outside a session (`coi container start`) keeps whatever
ssh-agent device it already had. coi now reconciles that device on start: a
container that has one gets it re-forwarded through the filtering relay, and it
is dropped when forwarding is off or the relay cannot start. A container without
the device gets none.

Tests that:
1. a container whose ssh-agent device exists gets it back through the relay on
   `coi container start`, and the container lists the host agent's key
2. with forward_agent = false the start removes the device
3. a container with no ssh-agent device still has none after a start
"""

import os
import shutil
import subprocess
import time

import pytest

from support.helpers import AGENT_KEY_COMMENT as KEY_COMMENT
from support.helpers import (
    AGENT_PROBE,
    calculate_container_name,
    container_device_get,
    container_running,
    exec_in,
    host_ssh_agent,
    run_coi_in_workspace,
    wait_for_incus_status,
    write_trusted_coi_config,
)


def _wait_state(coi_binary, name, want_running):
    deadline = time.time() + 60
    while time.time() < deadline:
        if container_running(name) == want_running:
            return
        time.sleep(1)
    raise AssertionError(f"{name} never reached running={want_running}")


def _stop(coi_binary, name):
    r = subprocess.run(
        [coi_binary, "container", "stop", name], capture_output=True, text=True, timeout=60
    )
    assert r.returncode == 0, f"stop should succeed. stderr: {r.stderr}"
    _wait_state(coi_binary, name, False)


def _start(coi_binary, name, env):
    r = subprocess.run(
        [coi_binary, "container", "start", name],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert r.returncode == 0, f"start should succeed. stderr: {r.stderr}"
    _wait_state(coi_binary, name, True)


@pytest.mark.skipif(shutil.which("ssh-agent") is None, reason="ssh-agent not installed on host")
def test_start_agent_forward_device(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. A persistent container gets the ssh-agent device from a forwarded run
    2. The run leaves the container stopped; `coi container start` re-points
       the device at the relay and the container lists the host agent's key
    3. With forward_agent = false, a start removes the device
    4. A container that never had the device still has none after a start
    """
    slot = 6
    container_name = calculate_container_name(workspace_dir, slot)
    with host_ssh_agent(KEY_COMMENT) as agent_sock:
        on = write_trusted_coi_config(
            "[container]\npersistent = true\n\n[ssh]\nforward_agent = true\n"
        )
        on["SSH_AUTH_SOCK"] = agent_sock
        first = run_coi_in_workspace(
            coi_binary,
            workspace_dir,
            ["sh", "-c", AGENT_PROBE],
            env=on,
            timeout=180,
            slot=slot,
        )
        assert first.returncode == 0 and KEY_COMMENT in first.stdout, (
            f"the forwarded run should list the key. out: {first.stdout} err: {first.stderr}"
        )

        # === Phase 2: the run left the container stopped; start re-forwards ===
        assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", (
            "the persistent run should have stopped its container"
        )
        _start(coi_binary, container_name, on)
        relay_sock = os.path.join(on["HOME"], ".coi", "run", container_name + ".default.agent.sock")
        connect = container_device_get(container_name, "ssh-agent", "connect")
        assert connect == f"unix:{relay_sock}", (
            f"the device should connect to the relay socket, got {connect}"
        )
        _rc, out = exec_in(coi_binary, container_name, AGENT_PROBE, timeout=120)
        assert KEY_COMMENT in out and "rc=0" in out, (
            f"the started container should reach the agent. out: {out}"
        )

        # === Phase 3: forwarding off drops the device ===
        off = write_trusted_coi_config(
            "[container]\npersistent = true\n\n[ssh]\nforward_agent = false\n"
        )
        off["SSH_AUTH_SOCK"] = agent_sock
        _stop(coi_binary, container_name)
        _start(coi_binary, container_name, off)
        assert container_device_get(container_name, "ssh-agent", "type") is None, (
            "the ssh-agent device should be removed when forwarding is off"
        )

        # === Phase 4: a container without the device gets none ===
        _stop(coi_binary, container_name)
        _start(coi_binary, container_name, on)
        assert container_device_get(container_name, "ssh-agent", "type") is None, (
            "a container whose device was dropped should not get one back"
        )
