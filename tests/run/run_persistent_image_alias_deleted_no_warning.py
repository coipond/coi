"""
Test for coi run - no outdated-image warning when the recorded image alias is deleted.

Tests that:
1. A persistent `coi run` container created from an image alias is reused by
   a later `coi run` on another image after that alias is deleted
2. The reuse prints no outdated-image warning
"""

import os
import subprocess
from pathlib import Path

from support.helpers import (
    calculate_container_name,
    rebuildable_image_alias,
    wait_for_incus_status,
    write_workspace_container_config,
)


def test_run_persistent_image_alias_deleted_no_warning(
    coi_binary, cleanup_containers, workspace_dir
):
    """
    Flow:
    1. Alias <alias> on the coi-default image; [container] persistent, image = <alias>
    2. coi run -- true: creates the container
    3. incus image alias delete <alias>; [container] image = coi-default
    4. coi run -- true: reuses the container, no warning
    """
    alias = f"coi-test-deleted-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)
    config_path = write_workspace_container_config(workspace_dir, persistent=True, image=alias)
    argv = [coi_binary, "run", "--workspace", workspace_dir, "--slot", "1", "--", "true"]

    with rebuildable_image_alias(alias):
        first = subprocess.run(argv, capture_output=True, text=True, timeout=180)
        assert first.returncode == 0, f"first run failed. stderr: {first.stderr}"
        assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"

        subprocess.run(
            ["incus", "image", "alias", "delete", alias],
            check=True,
            capture_output=True,
            timeout=30,
        )
        Path(config_path).unlink()
        write_workspace_container_config(workspace_dir, persistent=True, image="coi-default")
        second = subprocess.run(argv, capture_output=True, text=True, timeout=180)

    assert second.returncode == 0, f"second run failed. stderr: {second.stderr}"
    assert "runs an older build" not in second.stdout + second.stderr, (
        f"unexpected outdated-image warning. stderr: {second.stderr}"
    )
