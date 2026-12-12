"""
Test for coi shell in persistent mode - resume does NOT persist home directory files.

Verifies that:
1. Start dummy in persistent mode, exit to bash
2. Create a file ~/test.txt in container
3. Poweroff container (kept in persistent mode)
4. Delete container (to test pure resume behavior)
5. Resume session
6. The file ~/test.txt should NOT exist (only .claude is restored, not home dir)

This tests that --resume restores session data, not container state.
For container state preservation, use coi attach on a kept container.
"""

import subprocess
import time

from pexpect import EOF, TIMEOUT

from support.helpers import (
    calculate_container_name,
    child_output,
    exit_tool_to_bash,
    get_container_list,
    send_prompt,
    spawn_coi,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    wait_for_specific_container_deletion,
    wait_for_text_in_monitor,
    wait_for_text_on_screen,
    with_live_screen,
    write_workspace_container_config,
)


def test_persistent_resume_does_not_persist_home_files(
    coi_binary, cleanup_containers, workspace_dir
):
    """
    Test that persistent resume only restores .claude, not other home files.

    Flow:
    1. Start coi shell in persistent mode (via workspace config)
    2. Exit claude to bash
    3. Create ~/test.txt file
    4. Poweroff (container kept)
    5. Delete container (simulate starting fresh)
    6. Resume session
    7. Verify ~/test.txt does NOT exist
    8. Cleanup
    """
    env = {"COI_USE_DUMMY": "1"}

    # Persistence is config-driven: [container] persistent = true
    write_workspace_container_config(workspace_dir, persistent=True)

    # === Phase 1: Create file in persistent container ===

    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env=env,
        timeout=120,
    )

    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)

    container_name = calculate_container_name(workspace_dir, 1)

    # Quick interaction with dummy
    with with_live_screen(child) as monitor:
        send_prompt(child, "init session")
        responded = wait_for_text_in_monitor(monitor, "init session-BACK", timeout=30)
        assert responded, "Dummy CLI should respond"

    # Exit CLI to bash
    assert exit_tool_to_bash(child), "the tool should exit to bash"

    # Create a test file in home directory
    with with_live_screen(child) as monitor:
        child.send("touch ~/test.txt && echo FILE_CREATED_$((99+1))")
        time.sleep(0.3)
        child.send("\x0d")
        created = wait_for_text_in_monitor(monitor, "FILE_CREATED_100", timeout=10)
        assert created, "Should create test file"

    # Verify file exists
    with with_live_screen(child) as monitor:
        child.send("test -f ~/test.txt && echo EXISTS_$((200+22))")
        time.sleep(0.3)
        child.send("\x0d")
        exists = wait_for_text_in_monitor(monitor, "EXISTS_222", timeout=10)
        assert exists, "File should exist before poweroff"

    # Poweroff container
    child.send("sudo poweroff")
    time.sleep(0.3)
    child.send("\x0d")

    try:
        child.expect(EOF, timeout=60)
    except TIMEOUT:
        pass

    try:
        child.close(force=False)
    except Exception:
        child.close(force=True)

    status = wait_for_incus_status(container_name, "STOPPED")
    assert status == "STOPPED", f"{container_name} should be STOPPED after poweroff, got {status!r}"

    # In persistent mode, container is kept - delete it to test pure resume
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
    assert wait_for_specific_container_deletion(container_name), (
        f"{container_name} should be deleted"
    )

    # === Phase 2: Resume and verify file is gone ===

    child2 = spawn_coi(
        coi_binary,
        ["shell", "--resume"],
        cwd=workspace_dir,
        env=env,
        timeout=120,
    )

    wait_for_container_ready(child2, timeout=60)

    # Wait for resume
    try:
        wait_for_text_on_screen(child2, "Resuming session", timeout=30)
    except TimeoutError:
        pass  # Continue anyway to check file

    wait_for_prompt(child2, timeout=90)
    # Exit CLI to bash
    assert exit_tool_to_bash(child2), "the tool should exit to bash"

    # Check that file does NOT exist
    with with_live_screen(child2) as monitor:
        child2.send("test -f ~/test.txt && echo FILE_EXISTS || echo FILE_GONE_$((333+111))")
        time.sleep(0.3)
        child2.send("\x0d")
        file_gone = wait_for_text_in_monitor(monitor, "FILE_GONE_444", timeout=10)

    # Get output for debugging
    output = child_output(child2)

    # Cleanup
    child2.send("sudo poweroff")
    time.sleep(0.3)
    child2.send("\x0d")

    try:
        child2.expect(EOF, timeout=60)
    except TIMEOUT:
        pass

    try:
        child2.close(force=False)
    except Exception:
        child2.close(force=True)

    status = wait_for_incus_status(container_name, "STOPPED")
    assert status == "STOPPED", f"{container_name} should be STOPPED after poweroff, got {status!r}"

    # Force delete container
    container_name2 = calculate_container_name(workspace_dir, 1)
    subprocess.run(
        [coi_binary, "container", "delete", container_name2, "--force"],
        capture_output=True,
        timeout=30,
    )

    # Verify container is gone
    wait_for_specific_container_deletion(container_name2)
    containers = get_container_list()
    assert container_name2 not in containers, (
        f"Container {container_name2} should be deleted after cleanup"
    )

    # Assert file was NOT persisted
    assert file_gone, (
        f"~/test.txt should NOT exist after resume (only .claude is restored). Output:\n{output}"
    )
