"""
Test for coi kill - stops and keeps a delete-protected container.

Tests that:
1. Launch a container and enable delete protection
2. coi kill stops it and keeps it, and counts as killed
3. coi container delete refuses and names the override
4. coi container unprotect then delete removes it
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    incus_status,
    wait_for_incus_status,
    wait_for_specific_container_deletion,
)


def test_kill_delete_protected(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that coi kill stops a delete-protected container and keeps it.

    Flow:
    1. Launch a container and set security.protection.delete
    2. coi kill stops it and keeps it (exit 0, kept message)
    3. coi container delete refuses with the override command
    4. coi container unprotect clears the keys and delete removes it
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

    # === Phase 2: kill stops and keeps ===
    result = subprocess.run(
        [coi_binary, "kill", "--force", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, (
        f"kill of a protected container is the stop: exit 0. stderr: {result.stderr}"
    )
    assert "stopped, kept (delete-protected)" in result.stdout, (
        f"Should report the kept container. stdout:\n{result.stdout}"
    )
    assert "Killed 1 container(s)" in result.stdout, (
        f"The stop must count as killed. stdout:\n{result.stdout}"
    )
    assert wait_for_incus_status(container_name, "STOPPED", timeout=60) == "STOPPED", (
        "The protected container must be stopped, not deleted"
    )

    # === Phase 3: container delete refuses ===
    result = subprocess.run(
        [coi_binary, "container", "delete", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode != 0, (
        f"delete of a protected container must fail. stdout:\n{result.stdout}"
    )
    assert "delete-protected" in result.stderr + result.stdout, (
        f"Should name the refusal. stderr: {result.stderr}"
    )
    assert f"coi container unprotect {container_name}" in result.stderr + result.stdout, (
        f"Should name the override command. stderr: {result.stderr}"
    )
    assert incus_status(container_name) == "STOPPED", "The refused delete must leave the container"

    # === Phase 4: unprotect, then delete works ===
    result = subprocess.run(
        [coi_binary, "container", "unprotect", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"unprotect should succeed. stderr: {result.stderr}"

    result = subprocess.run(
        [coi_binary, "container", "delete", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"delete after unprotect should succeed. stderr: {result.stderr}"
    assert wait_for_specific_container_deletion(container_name, timeout=60), (
        "The container should be gone after unprotect + delete"
    )
