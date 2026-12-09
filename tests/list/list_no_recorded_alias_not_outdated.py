"""
Test for coi list - a container with no recorded image alias is not outdated.

Tests that:
1. A container whose image alias moved to another image, but which has no
   recorded alias (user.coi.image unset), has image_outdated false in
   `coi list --format=json`
2. `coi list` prints no `Image outdated:` line for it
"""

import os
import subprocess

from support.helpers import (
    calculate_container_name,
    coi_list_entry,
    launch_container,
    rebuildable_image_alias,
    run_coi_command,
)


def test_list_no_recorded_alias_not_outdated(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Alias <alias> on the coi-default image; coi container launch <alias>
    2. Move <alias> to a new image; incus config unset <container> user.coi.image
    3. coi list --format=json: image_outdated false
    4. coi list: no `Image outdated:` line
    """
    alias = f"coi-test-noalias-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)

    with rebuildable_image_alias(alias) as rebuild:
        launch_container(coi_binary, container_name, image=alias)
        rebuild()
        subprocess.run(
            ["incus", "config", "unset", container_name, "user.coi.image"],
            check=True,
            capture_output=True,
            timeout=30,
        )

        entry = coi_list_entry(coi_binary, container_name)
        text = run_coi_command(coi_binary, "list")

    assert entry is not None, f"{container_name} not listed"
    assert entry["image_outdated"] is False, f"listed outdated without an alias: {entry}"
    assert text.returncode == 0, f"coi list failed: {text.stderr}"
    assert container_name in text.stdout, f"{container_name} not listed:\n{text.stdout}"
    assert "Image outdated:" not in text.stdout, f"listed outdated:\n{text.stdout}"
