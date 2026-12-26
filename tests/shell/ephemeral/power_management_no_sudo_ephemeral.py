"""
Test for power management commands without sudo.

Tests that:
1. shutdown, poweroff, and reboot resolve to the /usr/local/bin wrappers
2. poweroff works without a sudo prefix: no "Access denied" error and the
   container is stopped and removed
"""

import subprocess
import time

from pexpect import EOF, TIMEOUT

from support.helpers import (
    calculate_container_name,
    exit_tool_to_bash,
    spawn_coi,
    wait_for_container_ready,
    wait_for_prompt,
    wait_for_specific_container_deletion,
    wait_for_text_in_monitor,
    with_live_screen,
    write_workspace_container_config,
)


def test_power_management_no_sudo(coi_binary, cleanup_containers, workspace_dir, dummy_image):
    """
    Test that shutdown/poweroff/reboot resolve to the wrapper scripts and that
    poweroff works without sudo.

    Flow:
    1. Start ephemeral session with dummy CLI
    2. Exit CLI to bash
    3. Verify the wrapper scripts exist in /usr/local/bin
    4. Verify each command resolves to its wrapper; the wrappers ignore their
       arguments, so running one with --help would really power the container
       off - the commands are checked, not run
    5. Power off without sudo and verify the container is removed - every
       wrapper runs `sudo /usr/local/libexec/coi-power`, so this proves the
       sudo path for all three commands
    """
    env = {"COI_USE_DUMMY": "1"}
    container_name = calculate_container_name(workspace_dir, 1)

    # Image selection is config-driven: [container] image = "..."
    write_workspace_container_config(workspace_dir, image=dummy_image)

    # === Phase 1: Start ephemeral session ===

    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env=env,
        timeout=120,
    )

    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)

    assert exit_tool_to_bash(child), "the tool should exit to bash"

    # === Phase 2: Verify wrapper scripts exist ===

    with with_live_screen(child) as monitor:
        time.sleep(1)
        child.send(
            "ls -la /usr/local/bin/shutdown /usr/local/bin/poweroff /usr/local/bin/reboot "
            "&& echo WRAPPERS_CHECK_DONE_$((90+9))"
        )
        time.sleep(0.5)
        child.send("\x0d")
        time.sleep(2)

        wrappers_exist = wait_for_text_in_monitor(monitor, "WRAPPERS_CHECK_DONE_99", timeout=20)

    # === Phase 3: Verify each command resolves to its wrapper ===

    with with_live_screen(child) as monitor:
        time.sleep(1)
        child.send(
            '[ "$(command -v shutdown)" = /usr/local/bin/shutdown ] '
            '&& [ "$(command -v poweroff)" = /usr/local/bin/poweroff ] '
            '&& [ "$(command -v reboot)" = /usr/local/bin/reboot ] '
            "&& echo PATHS_OK_$((90+9))"
        )
        time.sleep(0.5)
        child.send("\x0d")
        time.sleep(2)

        paths_ok = wait_for_text_in_monitor(monitor, "PATHS_OK_99", timeout=20)

    # === Phase 4: Test actual poweroff without sudo (cleanup) ===

    with with_live_screen(child) as monitor:
        time.sleep(1)
        child.send("poweroff")
        time.sleep(0.3)
        child.send("\x0d")
        time.sleep(2)

        # Should not see "Access denied" error during poweroff
        access_denied_actual_poweroff = wait_for_text_in_monitor(
            monitor, "Access denied", timeout=3
        )

    try:
        child.expect(EOF, timeout=60)
    except TIMEOUT:
        pass

    try:
        child.close(force=False)
    except Exception:
        child.close(force=True)

    deleted = wait_for_specific_container_deletion(container_name, timeout=60)

    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )

    assert wrappers_exist, "Wrapper scripts should exist in /usr/local/bin"
    assert paths_ok, "shutdown/poweroff/reboot should resolve to the /usr/local/bin wrappers"

    assert not access_denied_actual_poweroff, (
        "poweroff should work without sudo (no permission errors)"
    )
    assert deleted, (
        "poweroff without sudo should stop the container and ephemeral cleanup "
        "should remove it (waited 60s)"
    )
