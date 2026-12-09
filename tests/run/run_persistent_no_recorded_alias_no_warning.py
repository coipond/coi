"""
Test for coi run - no outdated-image warning for a container with no recorded image alias.

Tests that:
1. A persistent `coi run` container whose image alias moved to another image,
   but which has no recorded alias (user.coi.image unset), is reused by the
   next `coi run`
2. The reuse prints no outdated-image warning
"""

import os
import subprocess

from support.helpers import (
    calculate_container_name,
    rebuildable_image_alias,
    wait_for_incus_status,
    write_workspace_container_config,
)


def test_run_persistent_no_recorded_alias_no_warning(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Alias <alias> on the coi-default image; [container] persistent, image = <alias>
    2. coi run -- true: creates the container
    3. Move <alias> to a new image; incus config unset <container> user.coi.image
    4. coi run -- true: reuses the container, no warning
    """
    alias = f"coi-test-noalias-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)
    write_workspace_container_config(workspace_dir, persistent=True, image=alias)
    argv = [coi_binary, "run", "--workspace", workspace_dir, "--slot", "1", "--", "true"]

    with rebuildable_image_alias(alias) as rebuild:
        first = subprocess.run(argv, capture_output=True, text=True, timeout=180)
        assert first.returncode == 0, f"first run failed. stderr: {first.stderr}"
        assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"

        rebuild()
        subprocess.run(
            ["incus", "config", "unset", container_name, "user.coi.image"],
            check=True,
            capture_output=True,
            timeout=30,
        )
        second = subprocess.run(argv, capture_output=True, text=True, timeout=180)

    assert second.returncode == 0, f"second run failed. stderr: {second.stderr}"
    assert "runs an older build" not in second.stdout + second.stderr, (
        f"unexpected outdated-image warning. stderr: {second.stderr}"
    )
