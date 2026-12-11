"""
Test for coi shutdown - stops and keeps a delete-protected container.

Tests that:
1. Launch a container and enable delete protection
2. coi shutdown stops it gracefully and keeps it
3. Cleanup: unprotect, then coi shutdown deletes the kept container
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    wait_for_incus_status,
    wait_for_specific_container_deletion,
)


def test_shutdown_delete_protected(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that coi shutdown stops a delete-protected container and keeps it.

    Flow:
    1. Launch a container and set security.protection.delete
    2. coi shutdown stops it and keeps it (exit 0, kept message)
    3. unprotect, then coi shutdown deletes the stopped container
    """
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: Launch and protect ===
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

    # === Phase 2: shutdown stops and keeps ===
    result = subprocess.run(
        [coi_binary, "shutdown", "--force", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, (
        f"shutdown of a protected container is the stop: exit 0. stderr: {result.stderr}"
    )
    assert "stopped, kept (delete-protected)" in result.stdout, (
        f"Should report the kept container. stdout:\n{result.stdout}"
    )
    assert wait_for_incus_status(container_name, "STOPPED", timeout=90) == "STOPPED", (
        "The protected container must be stopped, not deleted"
    )

    # === Phase 3: unprotect, then coi shutdown deletes the kept container ===
    result = subprocess.run(
        [coi_binary, "container", "unprotect", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"unprotect should succeed. stderr: {result.stderr}"

    result = subprocess.run(
        [coi_binary, "shutdown", "--force", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, (
        f"shutdown after unprotect should succeed. stderr: {result.stderr}"
    )
    assert wait_for_specific_container_deletion(container_name, timeout=60), (
        "The container should be gone after unprotect + shutdown"
    )
