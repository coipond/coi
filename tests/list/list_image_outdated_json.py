"""
Test for coi list - image_outdated in JSON output.

Tests that:
1. A container created from an image alias has image_outdated false
2. After the alias moves to another image (as `coi build --force` moves it),
   `coi list --format=json` reports image_outdated true for it
"""

import os
import subprocess

from support.helpers import calculate_container_name, coi_list_entry, rebuildable_image_alias


def test_list_image_outdated_json(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Alias <alias> on the coi-default image; coi container launch <alias>
    2. coi list --format=json: image_outdated false
    3. Move <alias> to a new image
    4. coi list --format=json: image_outdated true
    """
    alias = f"coi-test-outdated-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)

    with rebuildable_image_alias(alias) as rebuild:
        result = subprocess.run(
            [coi_binary, "container", "launch", alias, container_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"launch failed: {result.stderr}"

        before = coi_list_entry(coi_binary, container_name)
        assert before is not None, f"{container_name} not listed"
        assert before["image_outdated"] is False, f"new container listed outdated: {before}"

        rebuild()
        after = coi_list_entry(coi_binary, container_name)

    assert after is not None, f"{container_name} not listed"
    assert after["image_outdated"] is True, f"container not listed outdated: {after}"
