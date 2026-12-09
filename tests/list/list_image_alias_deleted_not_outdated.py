"""
Test for coi list - a container whose image alias was deleted is not outdated.

Tests that:
1. A container created from an image alias whose alias is then deleted has
   image_outdated false in `coi list --format=json`
2. `coi list` prints no `Image outdated:` line for it
"""

import os
import subprocess

from support.helpers import calculate_container_name, coi_list_entry, rebuildable_image_alias


def test_list_image_alias_deleted_not_outdated(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Alias <alias> on the coi-default image; coi container launch <alias>
    2. incus image alias delete <alias>
    3. coi list --format=json: image_outdated false
    4. coi list: no `Image outdated:` line
    """
    alias = f"coi-test-deleted-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)

    with rebuildable_image_alias(alias):
        result = subprocess.run(
            [coi_binary, "container", "launch", alias, container_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"launch failed: {result.stderr}"
        subprocess.run(
            ["incus", "image", "alias", "delete", alias],
            check=True,
            capture_output=True,
            timeout=30,
        )

        entry = coi_list_entry(coi_binary, container_name)
        text = subprocess.run([coi_binary, "list"], capture_output=True, text=True, timeout=60)

    assert entry is not None, f"{container_name} not listed"
    assert entry["image_outdated"] is False, f"listed outdated after alias delete: {entry}"
    assert text.returncode == 0, f"coi list failed: {text.stderr}"
    assert container_name in text.stdout, f"{container_name} not listed:\n{text.stdout}"
    assert "Image outdated:" not in text.stdout, f"listed outdated:\n{text.stdout}"
