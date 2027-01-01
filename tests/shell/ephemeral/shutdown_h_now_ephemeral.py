"""
Test for coi shell - ephemeral session ended with `shutdown -h now`.

Tests that:
1. `shutdown -h now` in the session's bash stops the container
2. coi saves the session and deletes the ephemeral container
"""

from support.helpers import (
    calculate_container_name,
    exit_tool_to_bash,
    leave_session,
    spawn_coi,
    wait_for_container_ready,
    wait_for_prompt,
    wait_for_specific_container_deletion,
)


def test_ephemeral_session_shutdown_h_now(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that `shutdown -h now` ends an ephemeral session like a bare call.

    Flow:
    1. Start coi shell (ephemeral mode) with the dummy tool and exit to bash
    2. Run shutdown -h now to stop the container
    3. Verify coi exits with the session-save messages and the container is
       deleted
    """
    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env={"COI_USE_DUMMY": "1"},
        timeout=120,
    )

    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)

    container_name = calculate_container_name(workspace_dir, 1)

    assert exit_tool_to_bash(child), "the tool should exit to bash"

    # === Phase 1: End the session with the -h now form ===

    output = leave_session(child, "shutdown -h now")
    assert "no sudo in this session" not in output, f"shutdown -h now should run: {output}"

    # === Phase 2: coi saves the session and the container is deleted ===

    assert "Saving session data" in output or "Session data saved" in output, (
        f"Should see session save message. Got:\n{output}"
    )
    assert wait_for_specific_container_deletion(container_name, timeout=60), (
        f"shutdown -h now should stop the container and ephemeral cleanup should remove it "
        f"(waited 60s). Got:\n{output}"
    )
