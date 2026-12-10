"""
Test for coi run - warns when a reused persistent container runs an outdated image.

Tests that:
1. A persistent `coi run` container created from an image alias gets no
   outdated-image warning on its first run
2. After the alias moves to another image (as `coi build --force` moves it),
   the next `coi run` reuses the container and prints the warning once on
   stderr, naming the container and the alias and the remedy
"""

import os
import subprocess

from support.helpers import (
    calculate_container_name,
    rebuildable_image_alias,
    wait_for_incus_status,
    write_workspace_container_config,
)


def test_run_persistent_outdated_image_warning(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Alias <alias> on the coi-default image; [container] persistent, image = <alias>
    2. coi run -- true: creates the container, no warning
    3. Move <alias> to a new image
    4. coi run -- true: reuses the container, warning once on stderr
    """
    alias = f"coi-test-outdated-{os.urandom(4).hex()}"
    container_name = calculate_container_name(workspace_dir, 1)
    write_workspace_container_config(workspace_dir, persistent=True, image=alias)
    argv = [coi_binary, "run", "--workspace", workspace_dir, "--slot", "1", "--", "true"]
    warning = (
        f"Warning: container {container_name} runs an older build of image {alias} "
        "(the image was rebuilt after the container was created); "
        f"to use the new image, run 'coi shutdown {container_name}', "
        "then start again to recreate it"
    )

    with rebuildable_image_alias(alias) as rebuild:
        # === Phase 1: create the persistent container ===
        result = subprocess.run(argv, capture_output=True, text=True, timeout=180)
        assert result.returncode == 0, f"first run failed. stderr: {result.stderr}"
        assert "runs an older build" not in result.stdout + result.stderr, (
            f"a new container must not be outdated. stderr: {result.stderr}"
        )

        assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"

        # === Phase 2: rebuild the image, reuse the container ===
        rebuild()
        result = subprocess.run(argv, capture_output=True, text=True, timeout=180)

    assert result.returncode == 0, f"second run failed. stderr: {result.stderr}"
    assert result.stderr.count(warning) == 1, (
        f"expected the warning once on stderr:\n{warning}\n--- stderr ---\n{result.stderr}"
    )
    assert "runs an older build" not in result.stdout, f"warning on stdout: {result.stdout}"
