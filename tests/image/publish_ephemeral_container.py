"""
Test for coi image publish - running ephemeral container.

Tests that:
1. A running `coi container launch --ephemeral` container is published, not
   lost to Incus' delete on stop
2. The image holds the container's files
3. The container is deleted after the publish
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    container_cat,
    exec_in,
    image_fingerprint,
    incus_status,
    launch_container,
    wait_for_container_started,
)


def test_publish_ephemeral_container(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Launch an ephemeral container and write a marker file
    2. coi image publish while it runs
    3. The image exists and the container is gone
    4. A container launched from the image has the marker
    """
    container_name = calculate_container_name(workspace_dir, 1)
    image_name = f"test-ephemeral-{container_name}"

    # === Phase 1: Launch an ephemeral container with a marker ===

    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name, "--ephemeral"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Launch should succeed. stderr: {result.stderr}"
    assert wait_for_container_started(coi_binary, container_name), "Container should start"
    rc, out = exec_in(coi_binary, container_name, "echo published-work > /root/marker && sync")
    assert rc == 0, f"Marker should be written: {out}"

    try:
        # === Phase 2: Publish the running container ===

        result = subprocess.run(
            [coi_binary, "image", "publish", container_name, image_name],
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert result.returncode == 0, f"Publish should succeed. stderr: {result.stderr}"

        # === Phase 3: Image exists, container is gone ===

        assert image_fingerprint(image_name), f"Image {image_name} should exist"
        assert incus_status(container_name) == "", "Container should be deleted after the publish"

        # === Phase 4: The image holds the marker ===

        copy_name = calculate_container_name(workspace_dir, 2)
        launch_container(coi_binary, copy_name, image=image_name)
        ok, content = container_cat(coi_binary, copy_name, "/root/marker")
        assert ok and "published-work" in content, f"Image should hold the marker, got: {content}"
    finally:
        subprocess.run(
            [coi_binary, "image", "delete", image_name],
            capture_output=True,
            timeout=60,
        )
