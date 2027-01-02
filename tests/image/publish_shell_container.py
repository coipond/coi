"""
Test for coi image publish - a running non-persistent coi shell container.

Tests that:
1. Publishing a running `coi shell` container from another process does not
   lose it: the publish stops the container, the shell ends, and its session
   cleanup must not delete the container while the publish still reads it.
2. The cleanup leaves the container to the publish (the two overlap), the image
   is created, and the publish deletes the container.
3. The session is not marked persistent to keep it.
"""

import glob
import json
import subprocess
from pathlib import Path

import pexpect

from support.helpers import (
    calculate_container_name,
    child_output_text,
    exec_in,
    image_fingerprint,
    incus_status,
    spawn_shell_ready,
)


def test_publish_shell_container(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Start a dummy `coi shell` (slot 1) and fill its rootfs so the publish
       runs long enough to overlap the shell's cleanup.
    2. `coi image publish` the container from a second process: it stops the
       container, which ends the shell.
    3. The shell's cleanup finds the publish lock held and leaves the container
       to the publish (its message proves the two overlapped).
    4. The image exists and the container is gone; no session is persistent.
    """
    container_name = calculate_container_name(workspace_dir, 1)
    image_name = f"test-shell-{container_name}"
    publish = None

    # === Phase 1: A running shell with a large rootfs ===

    child = spawn_shell_ready(coi_binary, workspace_dir, {"COI_USE_DUMMY": "1"})
    rc, out = exec_in(
        coi_binary,
        container_name,
        "dd if=/dev/urandom of=/home/code/big.bin bs=1M count=1024 status=none",
        timeout=180,
    )
    assert rc == 0, f"rootfs fill should succeed: {out}"

    try:
        # === Phase 2: Publish from a second process (stops the container) ===

        publish = subprocess.Popen(
            [coi_binary, "image", "publish", container_name, image_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        # === Phase 3: The shell ends at the stop; its cleanup leaves the container ===

        # The leave-alone message proves the two overlapped.
        try:
            child.expect(pexpect.EOF, timeout=120)
        except pexpect.TIMEOUT:
            pass
        child.close()
        output = child_output_text(child)
        assert "publishing" in output, (
            f"the shell cleanup should have left the container to the publish:\n{output}"
        )

        # === Phase 4: The publish completes and deletes the container ===

        publish_out, _ = publish.communicate(timeout=300)
        assert publish.returncode == 0, f"publish should succeed: {publish_out}"
        assert image_fingerprint(image_name), f"image {image_name} should exist"
        assert incus_status(container_name) == "", "container should be gone after the publish"

        # === Phase 5: The saved session exists and is not persistent ===

        found = False
        for meta_path in glob.glob(
            str(Path.home() / ".coi" / "sessions-*" / "*" / "metadata.json")
        ):
            try:
                meta = json.loads(Path(meta_path).read_text())
            except (OSError, ValueError):
                continue
            if meta.get("container_name") == container_name:
                found = True
                assert not meta.get("persistent", False), (
                    f"leaving the container to a publish must not mark the session persistent: {meta_path}"
                )
        assert found, f"no saved session metadata names {container_name}: the check proved nothing"
    finally:
        if child.isalive():
            child.kill(force=True)
        if publish is not None and publish.poll() is None:
            publish.kill()
            publish.wait(timeout=30)
        subprocess.run(
            [coi_binary, "image", "delete", image_name],
            capture_output=True,
            timeout=60,
        )
