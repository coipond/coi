"""
Test for coi shell in persistent mode - SIGTERM during setup stops the
container and keeps it.

Tests that:
1. SIGTERM during the setup of a new persistent container stops it, kept
2. SIGTERM while setup restarts that stopped container stops it again, kept
"""

import os
import signal
import time

from pexpect import EOF

from support.helpers import (
    calculate_container_name,
    child_output,
    incus_status,
    spawn_coi,
    wait_for_text,
    write_workspace_container_config,
)


def interrupt_setup(coi_binary, workspace_dir, marker):
    """Start coi shell, send SIGTERM once marker is printed, return the output."""
    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env={"COI_USE_DUMMY": "1"},
        timeout=120,
    )
    wait_for_text(child, marker, timeout=120)
    os.kill(child.pid, signal.SIGTERM)
    child.expect(EOF, timeout=120)
    output = child_output(child)
    child.close(force=True)
    return output


def wait_for_status(container_name, want, timeout=60):
    """Poll incus until the container has status want; return the last one."""
    deadline = time.monotonic() + timeout
    status = incus_status(container_name)
    while status != want and time.monotonic() < deadline:
        time.sleep(0.5)
        status = incus_status(container_name)
    return status


def test_signal_during_setup_keeps_stopped_container(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Start coi shell (persistent) with the dummy tool
    2. SIGTERM once the container is created ("Waiting for container to be ready")
    3. Verify the container exists and is STOPPED
    4. Start coi shell again, SIGTERM once it restarts ("Starting existing container")
    5. Verify the container still exists and is STOPPED
    """
    write_workspace_container_config(workspace_dir, persistent=True)
    container_name = calculate_container_name(workspace_dir, 1)

    output = interrupt_setup(coi_binary, workspace_dir, "Waiting for container to be ready")
    assert "Launch interrupted, stopping the container (kept)" in output, output
    status = wait_for_status(container_name, "STOPPED")
    assert status == "STOPPED", f"new container: status {status!r}, want STOPPED. Output:\n{output}"

    output = interrupt_setup(coi_binary, workspace_dir, "Starting existing container")
    assert "Launch interrupted, stopping the container (kept)" in output, output
    status = wait_for_status(container_name, "STOPPED")
    assert status == "STOPPED", (
        f"restarted container: status {status!r}, want STOPPED. Output:\n{output}"
    )
