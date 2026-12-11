"""
Test for the forensic copy of a delete-protected container.

On a security kill the monitor copies the container first (clearing both
protection keys on the copy, so pruneForensicCopies can delete it) and then
stops the original, which delete protection keeps. This test pins the
premise end-to-end with the same `incus copy` the monitor runs.

Tests that:
1. Launch a container and enable delete protection
2. The forensic-style copy (keys cleared) succeeds and carries no protection
3. The copy is deletable — pruning a protected container's copy works
4. The original stays protected
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    incus_status,
    wait_for_incus_status,
    wait_for_specific_container_deletion,
)


def test_forensic_copy_of_protected_is_prunable(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that a forensic copy of a protected container can be pruned.

    Flow:
    1. Launch a container and set both protection keys
    2. incus copy with the keys cleared (what the monitor does before a kill)
    3. incus delete --force removes the copy (the prune step)
    4. The original is still there and still protected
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
        [
            "incus",
            "config",
            "set",
            container_name,
            "security.protection.delete=true",
            "user.coi.delete_protection=true",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Setting protection should succeed. stderr: {result.stderr}"

    # === Phase 2: the monitor's forensic copy clears both keys ===
    # The copy name is outside the cleanup fixture's slot names, so the test
    # removes it itself: a failure below must not leak it into the lane.
    try:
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

        # === Phase 3: the copy is prunable ===
        result = subprocess.run(
            ["incus", "delete", "--force", copy_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, (
            f"The forensic copy must be deletable. stderr: {result.stderr}"
        )
        assert wait_for_specific_container_deletion(copy_name, timeout=60), (
            "The forensic copy should be gone after the prune"
        )
    finally:
        # Best-effort: the copy carries no protection, so a plain delete works
        # whether or not phase 3 ran.
        subprocess.run(["incus", "delete", "--force", copy_name], capture_output=True, timeout=120)

    # === Phase 4: the original is untouched and still protected ===
    assert incus_status(container_name) == "RUNNING", "The original must still be running"
    result = subprocess.run(
        ["incus", "delete", "--force", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode != 0, "The original must still be delete-protected"
