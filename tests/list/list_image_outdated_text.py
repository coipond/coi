"""
Test for coi list - Image outdated line in text output.

Tests that:
1. A container created from an image alias has no `Image outdated:` line
2. After the alias moves to another image (as `coi build --force` moves it),
   `coi list` prints the `Image outdated:` line naming the alias and the
   remedy for the container
"""

import os
import subprocess

from support.helpers import calculate_container_name, rebuildable_image_alias


def test_list_image_outdated_text(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Alias <alias> on the coi-default image; coi container launch <alias>
    2. coi list: no `Image outdated:` line
    3. Move <alias> to a new image
    4. coi list: `Image outdated:` line for the container
    """
    alias = f"coi-test-outdated-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)
    line = (
        f"Image outdated: {alias} was rebuilt since creation "
        f"(coi shutdown {container_name}, then start again to recreate)"
    )

    def coi_list():
        result = subprocess.run([coi_binary, "list"], capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, f"coi list failed: {result.stderr}"
        assert container_name in result.stdout, f"{container_name} not listed:\n{result.stdout}"
        return result.stdout

    with rebuildable_image_alias(alias) as rebuild:
        result = subprocess.run(
            [coi_binary, "container", "launch", alias, container_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"launch failed: {result.stderr}"

        before = coi_list()
        assert "Image outdated:" not in before, f"new container listed outdated:\n{before}"

        rebuild()
        after = coi_list()

    assert line in after, f"expected line:\n{line}\n--- coi list ---\n{after}"
