"""
Test for coi clean - keeps a delete-protected stopped container.

Tests that:
1. Launch a container, protect it with coi container protect, and stop it
2. coi clean --force skips it and prints the kept note
3. coi clean --all --force skips it too: no clean flag overrides protection
4. Cleanup: unprotect and delete
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    incus_status,
    wait_for_incus_status,
    wait_for_specific_container_deletion,
)


def test_clean_delete_protected(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that coi clean skips a delete-protected stopped container.

    Flow:
    1. Launch a container, protect it with coi container protect, stop it
    2. coi clean --force keeps it and prints the kept note
    3. coi clean --all --force keeps it too
    4. unprotect and delete for cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: Launch, protect, stop ===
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

    result = subprocess.run(
        ["incus", "stop", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container stop should succeed. stderr: {result.stderr}"
    assert wait_for_incus_status(container_name, "STOPPED", timeout=60) == "STOPPED"

    # === Phase 2: clean keeps it ===
    result = subprocess.run(
        [coi_binary, "clean", "--force"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"coi clean --force should succeed. stderr: {result.stderr}"
    assert "Kept 1 delete-protected container(s)" in result.stdout, (
        f"Should report the kept container. stdout:\n{result.stdout}"
    )
    assert f"Deleting container {container_name}" not in result.stdout, (
        f"Must not delete the protected container. stdout:\n{result.stdout}"
    )
    assert incus_status(container_name) == "STOPPED", "The protected container must still exist"

    # === Phase 3: --all --force keeps it too: no clean flag overrides
    # protection, only coi container unprotect does ===
    result = subprocess.run(
        [coi_binary, "clean", "--all", "--force"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, (
        f"coi clean --all --force should succeed. stderr: {result.stderr}"
    )
    assert "Kept 1 delete-protected container(s)" in result.stdout, (
        f"--all must not override protection. stdout:\n{result.stdout}"
    )
    assert incus_status(container_name) == "STOPPED", "The protected container must still exist"

    # === Phase 4: unprotect and delete (cleanup) ===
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
