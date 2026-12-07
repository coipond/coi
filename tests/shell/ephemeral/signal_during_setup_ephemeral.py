"""
Test for coi shell - SIGTERM during setup removes the new container.

Tests that:
1. SIGTERM after the container is created, before it is ready, ends coi shell
2. No container is left for the ephemeral launch
"""

import os
import signal

from pexpect import EOF

from support.helpers import (
    calculate_container_name,
    child_output,
    incus_status,
    spawn_coi,
    wait_for_specific_container_deletion,
    wait_for_text,
)


def test_signal_during_setup_removes_container(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Start coi shell (ephemeral) with the dummy tool
    2. Wait for "Waiting for container to be ready" (container created)
    3. Send SIGTERM to coi
    4. Verify coi exits and the container is gone
    """
    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env={"COI_USE_DUMMY": "1"},
        timeout=120,
    )
    container_name = calculate_container_name(workspace_dir, 1)

    wait_for_text(child, "Waiting for container to be ready", timeout=120)
    os.kill(child.pid, signal.SIGTERM)

    child.expect(EOF, timeout=120)
    output = child_output(child)
    child.close(force=True)

    assert "Launch interrupted, removing the container" in output, output
    assert wait_for_specific_container_deletion(container_name, timeout=60), (
        f"container {container_name} left behind ({incus_status(container_name)}). Output:\n{output}"
    )
