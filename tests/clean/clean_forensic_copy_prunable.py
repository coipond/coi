"""
Test for coi clean - keeps the persistent forensic copy of a protected container.

On a security kill the monitor copies the container first, clearing both
protection keys on the copy, and then stops the original, which delete
protection keeps. A real delete-protected container is persistent
(delete_protection implies it) and `incus copy` carries the user.* keys
over, so the copy inherits user.coi.persistent=true: `coi clean` without
--include-persistent keeps it, and only the monitor's own prune — a direct
`incus delete --force` — removes it. This test pins both halves.

Tests that:
1. Launch a container, make it persistent and protect it
2. The forensic-style copy (protection keys cleared) exists, stopped, persistent
3. coi clean --all --force keeps the persistent copy
4. incus delete --force (the monitor's prune call) removes the copy; the original survives protected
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
    Test that coi clean keeps the persistent forensic copy until the prune deletes it.

    Flow:
    1. Launch a container, make it persistent (coi persist), protect it
    2. incus copy with the protection keys cleared (what the monitor does before a kill)
    3. coi clean --all --force keeps the persistent copy
    4. incus delete --force (pruneForensicCopies' call) removes the copy; the
       original is untouched and still protected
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
        # === Phase 2: the monitor's forensic copy clears the protection keys ===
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
        assert container_config_get(copy_name, "user.coi.persistent") == "true", (
            "incus copy carries user.coi.persistent over: the copy is persistent"
        )

        # === Phase 3: coi clean --all --force keeps the persistent copy ===
        result = subprocess.run(
            [coi_binary, "clean", "--all", "--force"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert result.returncode == 0, (
            f"coi clean --all --force should succeed. stderr: {result.stderr}"
        )
        assert "persistent" in result.stdout, (
            f"clean should report the kept persistent copy. stdout: {result.stdout}"
        )
        assert incus_status(copy_name) == "STOPPED", (
            "The persistent copy survives coi clean without --include-persistent"
        )

        # === Phase 4: the monitor's prune call removes it; the original stands ===
        result = subprocess.run(
            ["incus", "delete", "--force", copy_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, (
            f"The copy must be deletable without protection (pruneForensicCopies' call). stderr: {result.stderr}"
        )
        assert wait_for_specific_container_deletion(copy_name, timeout=60), (
            "The forensic copy should be gone after the prune"
        )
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
        # whether or not phase 4 ran.
        subprocess.run(["incus", "delete", "--force", copy_name], capture_output=True, timeout=120)
