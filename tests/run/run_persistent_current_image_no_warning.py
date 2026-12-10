"""
Test for coi run - no outdated-image warning while the image alias is unchanged.

Tests that:
1. A persistent `coi run` container created from an image alias is reused by
   the next `coi run`
2. While the alias still names the image the container was created from,
   neither run prints the outdated-image warning
"""

import os
import subprocess

from support.helpers import (
    calculate_container_name,
    rebuildable_image_alias,
    wait_for_incus_status,
    write_workspace_container_config,
)


def test_run_persistent_current_image_no_warning(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Alias <alias> on the coi-default image; [container] persistent, image = <alias>
    2. coi run -- true twice: the second run reuses the container
    3. Neither run prints the warning
    """
    alias = f"coi-test-current-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)
    write_workspace_container_config(workspace_dir, persistent=True, image=alias)
    argv = [coi_binary, "run", "--workspace", workspace_dir, "--slot", "1", "--", "true"]

    with rebuildable_image_alias(alias):
        first = subprocess.run(argv, capture_output=True, text=True, timeout=180)
        assert first.returncode == 0, f"first run failed. stderr: {first.stderr}"
        assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"
        second = subprocess.run(argv, capture_output=True, text=True, timeout=180)

    assert second.returncode == 0, f"second run failed. stderr: {second.stderr}"
    for run in (first, second):
        assert "runs an older build" not in run.stdout + run.stderr, (
            f"unexpected outdated-image warning. stderr: {run.stderr}"
        )
