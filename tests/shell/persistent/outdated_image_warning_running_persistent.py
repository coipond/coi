"""
Test for coi shell - warns when a reused running persistent container runs an outdated image.

Tests that:
1. After the image alias a running persistent container was created from
   moves to another image (as `coi build --force` moves it), `coi shell
   --resume` onto that container reuses it while it runs and prints the
   outdated-image warning once, naming the container and the alias
"""

import os

from support.helpers import (
    CLAUDE_SESSIONS_DIR,
    calculate_container_name,
    exit_tool_and_poweroff,
    exit_tool_to_bash,
    leave_session,
    rebuildable_image_alias,
    session_for_container,
    spawn_coi,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    write_workspace_container_config,
)


def test_shell_outdated_image_warning_running_persistent(
    coi_binary, cleanup_containers, workspace_dir
):
    """
    Flow:
    1. Alias <alias> on the coi-default image; [container] persistent, image = <alias>
    2. coi shell; exit the tool and bash: the container keeps running
    3. Move <alias> to a new image
    4. coi shell --resume=<id>: reuses the running container, warning once
    5. Poweroff
    """
    env = {"COI_USE_DUMMY": "1"}
    alias = f"coi-test-outdated-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)
    write_workspace_container_config(workspace_dir, persistent=True, image=alias)
    warning = f"Warning: container {container_name} runs an older build of image {alias} "

    with rebuildable_image_alias(alias) as rebuild:
        # === Phase 1: persistent session, left running ===
        child = spawn_coi(coi_binary, ["shell"], cwd=workspace_dir, env=env, timeout=120)
        wait_for_container_ready(child, timeout=90)
        wait_for_prompt(child, timeout=90)
        assert exit_tool_to_bash(child), "the tool should exit to bash"
        leave_session(child, "exit", require_exit=True)
        assert wait_for_incus_status(container_name, "RUNNING") == "RUNNING", "not running"
        session_id = session_for_container(CLAUDE_SESSIONS_DIR, container_name)
        assert session_id, f"no saved session for {container_name}"

        # === Phase 2: rebuild the image, resume onto the running container ===
        rebuild()
        child = spawn_coi(
            coi_binary, ["shell", f"--resume={session_id}"], cwd=workspace_dir, env=env, timeout=120
        )
        wait_for_container_ready(child, timeout=90)
        wait_for_prompt(child, timeout=90)
        output = exit_tool_and_poweroff(child)

    assert "Container already running, reusing" in output, (
        f"running container not reused:\n{output}"
    )
    assert output.count(warning) == 1, f"expected the warning once:\n{warning}\n{output}"
