"""
Test for coi shell - warns when a reused running persistent container runs an outdated image.

Tests that:
1. After the image alias a running persistent container was created from
   moves to another image (as `coi build --force` moves it), `coi shell`
   reuses the running container and prints the outdated-image warning once,
   naming the container and the alias
"""

import os
import subprocess

from support.helpers import (
    calculate_container_name,
    exit_tool_and_poweroff,
    rebuildable_image_alias,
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
    2. coi run --slot 1 -- true: creates the container and leaves it stopped
    3. incus start <container>
    4. Move <alias> to a new image
    5. coi shell --slot 1: reuses the running container, warning once
    6. Poweroff
    """
    alias = f"coi-test-outdated-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)
    write_workspace_container_config(workspace_dir, persistent=True, image=alias)
    warning = f"Warning: container {container_name} runs an older build of image {alias} "

    with rebuildable_image_alias(alias) as rebuild:
        # === Phase 1: create the persistent container and start it ===
        result = subprocess.run(
            [coi_binary, "run", "--workspace", workspace_dir, "--slot", "1", "--", "true"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert result.returncode == 0, f"run failed. stderr: {result.stderr}"
        assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"
        subprocess.run(
            ["incus", "start", container_name], check=True, capture_output=True, timeout=120
        )
        assert wait_for_incus_status(container_name, "RUNNING") == "RUNNING", "not running"

        # === Phase 2: rebuild the image, reuse the running container ===
        rebuild()
        child = spawn_coi(
            coi_binary,
            ["shell", "--slot", "1"],
            cwd=workspace_dir,
            env={"COI_USE_DUMMY": "1"},
            timeout=120,
        )
        wait_for_container_ready(child, timeout=90)
        wait_for_prompt(child, timeout=90)
        output = exit_tool_and_poweroff(child)

    assert "Container already running, reusing" in output, (
        f"running container not reused:\n{output}"
    )
    assert output.count(warning) == 1, f"expected the warning once:\n{warning}\n{output}"
