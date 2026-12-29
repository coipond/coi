"""
Test for coi image publish - container of a live coi run.

Tests that:
1. The container of a non-persistent `coi run` is published while the run is
   still using it
2. The run, ended by the publish's stop, does not delete the container before
   the image exists
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    exec_in,
    image_fingerprint,
    incus_status,
    wait_for,
)


def test_publish_run_container(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. coi run --slot 1 -- sh -c <write a marker, wait>
    2. coi image publish <container> once the marker exists
    3. The image exists and the container is gone
    4. The run ended without cleaning up the container
    """
    container_name = calculate_container_name(workspace_dir, 1)
    image_name = f"test-run-{container_name}"

    # === Phase 1: Start a run that stays up ===

    argv = [coi_binary, "run", "--workspace", workspace_dir, "--slot", "1"]
    proc = subprocess.Popen(
        [*argv, "--", "sh", "-c", "echo work > ~/marker; sync; sleep 600"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        cwd=workspace_dir,
    )
    try:
        assert wait_for(
            lambda: (
                incus_status(container_name) == "RUNNING"
                and exec_in(coi_binary, container_name, "test -s /home/code/marker")[0] == 0
            ),
            timeout=180,
        ), "The run should write its marker"

        # === Phase 2: Publish the run's container ===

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

        # === Phase 4: The run did not clean up the container ===

        output, _ = proc.communicate(timeout=120)
        assert "Cleaning up container" not in output, f"The run deleted its container:\n{output}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=30)
        subprocess.run(
            [coi_binary, "image", "delete", image_name],
            capture_output=True,
            timeout=60,
        )
