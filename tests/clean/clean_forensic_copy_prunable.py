"""
Test for coi clean - deletes the forensic copy of a persistent container.

On a security kill the monitor copies the container first, clearing the
protection and persistence keys on the copy, and then stops the original,
which delete protection keeps. A real delete-protected container is
persistent (delete_protection implies it) and `incus copy` carries the
user.* keys over, so without the cleared key the copy would inherit
user.coi.persistent=true and `coi clean` without --include-persistent
would keep it. The copy is created with user.coi.persistent=false, so
clean deletes it like any other stopped container while the original
stays persistent and protected.

Tests that:
1. Launch a container, make it persistent and protect it
2. The forensic-style copy (protection and persistence keys cleared) exists, stopped, not persistent
3. coi clean --all --force deletes the copy; the original survives running, persistent and protected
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
    Test that coi clean deletes the forensic copy of a persistent container.

    Flow:
    1. Launch a container, make it persistent (coi persist), protect it
    2. incus copy with the protection and persistence keys cleared (what the
       monitor does before a kill)
    3. coi clean --all --force deletes the copy; the original is untouched,
       still persistent and delete-protected
    """
    container_name = calculate_container_name(workspace_dir, 1)
    copy_name = f"{container_name}-forensic"

    # === Phase 1: launch, persist, protect ===
    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
    assert wait_for_incus_status(container_name, "RUNNING", timeout=60) == "RUNNING"

    result = subprocess.run(
        [coi_binary, "persist", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"persist should succeed. stderr: {result.stderr}"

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
        # === Phase 2: the monitor's forensic copy clears the inherited keys ===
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
                "-c",
                "user.coi.persistent=false",
            ],
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert result.returncode == 0, f"Forensic copy should succeed. stderr: {result.stderr}"
        assert wait_for_incus_status(copy_name, "STOPPED", timeout=60) == "STOPPED", (
            "The copy exists (stopped) after the copy"
        )
        assert container_config_get(copy_name, "user.coi.persistent") == "false", (
            "The copy is created with user.coi.persistent=false: it is not persistent"
        )

        # === Phase 3: coi clean --all --force deletes the copy; the original stands ===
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
            "The forensic copy must be deleted by coi clean without --include-persistent"
        )
        assert incus_status(container_name) == "RUNNING", "The original must still be running"
        assert container_config_get(container_name, "user.coi.persistent") == "true", (
            "The original must still be persistent"
        )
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
