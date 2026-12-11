"""
Test for coi clean - prunes a forensic copy of a delete-protected container.

On a security kill the monitor copies the container first, clearing both
protection keys on the copy so it can be pruned, and then stops the
original, which delete protection keeps. This test pins the premise
end-to-end: a copy made the way the monitor makes it (`incus copy` with
the keys cleared) is swept by coi clean while the protected original
survives untouched.

Tests that:
1. Launch a container and protect it with coi container protect
2. The forensic-style copy (keys cleared) exists, stopped
3. coi clean --all --force deletes the copy
4. The original survives: still RUNNING, still protected
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    container_config_get,
    incus_status,
    wait_for_incus_status,
    wait_for_specific_container_deletion,
)


def test_clean_forensic_copy_prunable(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that coi clean prunes a forensic copy of a protected container.

    Flow:
    1. Launch a container and protect it with coi container protect
    2. incus copy with both keys cleared (what the monitor does before a kill)
    3. coi clean --all --force deletes the copy
    4. The original is untouched and still protected
    """
    container_name = calculate_container_name(workspace_dir, 1)
    copy_name = f"{container_name}-forensic"

    # === Phase 1: launch and protect ===
    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
    assert wait_for_incus_status(container_name, "RUNNING", timeout=60) == "RUNNING"

    result = subprocess.run(
        [coi_binary, "container", "protect", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"protect should succeed. stderr: {result.stderr}"

    # The copy name is outside the cleanup fixture's slot names, so the test
    # removes it itself: a failure below must not leak it into the lane.
    try:
        # === Phase 2: the monitor's forensic copy clears both keys ===
        result = subprocess.run(
            [
                "incus",
                "copy",
                container_name,
                copy_name,
                "-c",
                "security.protection.delete=false",
                "-c",
                "user.coi.delete_protection=false",
            ],
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert result.returncode == 0, f"Forensic copy should succeed. stderr: {result.stderr}"
        assert wait_for_incus_status(copy_name, "STOPPED", timeout=60) == "STOPPED", (
            "The copy exists (stopped) after the copy"
        )

        # === Phase 3: coi clean --all --force prunes the copy ===
        result = subprocess.run(
            [coi_binary, "clean", "--all", "--force"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert result.returncode == 0, (
            f"coi clean --all --force should succeed. stderr: {result.stderr}"
        )
        assert wait_for_specific_container_deletion(copy_name, timeout=60), (
            "The forensic copy should be gone after the clean"
        )

        # === Phase 4: the original is untouched and still protected ===
        assert incus_status(container_name) == "RUNNING", "The original must still be running"
        assert container_config_get(container_name, "security.protection.delete") == "true", (
            "The original must still be delete-protected"
        )
        result = subprocess.run(
            ["incus", "delete", "--force", container_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode != 0, "The original must still be delete-protected"
    finally:
        # Best-effort: the copy carries no protection, so a plain delete works
        # whether or not phase 3 ran.
        subprocess.run(["incus", "delete", "--force", copy_name], capture_output=True, timeout=120)
