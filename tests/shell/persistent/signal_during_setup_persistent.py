"""
Test for coi shell in persistent mode - SIGTERM during setup removes the
container the launch created and keeps a restarted one.

Tests that:
1. SIGTERM during the setup of a new persistent container removes it
2. SIGTERM while setup restarts a stopped persistent container stops it, kept
"""

import os
import signal

from pexpect import EOF

from support.helpers import (
    calculate_container_name,
    child_output,
    exit_tool_and_poweroff,
    incus_status,
    spawn_coi,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    wait_for_specific_container_deletion,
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


def test_signal_during_setup_removes_created_keeps_restarted(
    coi_binary, cleanup_containers, workspace_dir
):
    """
    Flow:
    1. Start coi shell (persistent) with the dummy tool
    2. SIGTERM once the container is created ("Waiting for container to be ready")
    3. Verify the container is removed
    4. Run a full persistent session and poweroff, leaving a stopped container
    5. Start coi shell again, SIGTERM once it restarts ("Starting existing container")
    6. Verify the container still exists and is STOPPED
    """
    write_workspace_container_config(workspace_dir, persistent=True)
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: SIGTERM during the setup of a new container removes it ===

    output = interrupt_setup(coi_binary, workspace_dir, "Waiting for container to be ready")
    assert "Launch interrupted, removing the container" in output, output
    assert wait_for_specific_container_deletion(container_name, timeout=60), (
        f"new container left behind ({incus_status(container_name)}). Output:\n{output}"
    )

    # === Phase 2: a full session leaves a stopped persistent container ===

    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env={"COI_USE_DUMMY": "1"},
        timeout=120,
    )
    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)
    exit_tool_and_poweroff(child)
    status = wait_for_incus_status(container_name, "STOPPED")
    assert status == "STOPPED", f"container after poweroff: status {status!r}, want STOPPED"

    # === Phase 3: SIGTERM while setup restarts it stops it, kept ===

    output = interrupt_setup(coi_binary, workspace_dir, "Starting existing container")
    assert "Launch interrupted, stopping the container (kept)" in output, output
    status = wait_for_incus_status(container_name, "STOPPED")
    assert status == "STOPPED", (
        f"restarted container: status {status!r}, want STOPPED. Output:\n{output}"
    )
