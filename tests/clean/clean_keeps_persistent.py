"""
Test for coi clean - keeps stopped persistent containers unless --include-persistent.

Tests that:
1. coi clean --force deletes a stopped ephemeral container
2. It keeps a stopped persistent container and prints how many it kept
3. coi clean --force --include-persistent lists it as "(persistent)" and deletes it
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    incus_status,
    start_background_shell,
    wait_for_incus_status,
    write_trusted_coi_config,
)


def stop_container(coi_binary, name):
    """Stop name and wait until Incus reports it STOPPED."""
    result = subprocess.run(
        [coi_binary, "container", "stop", name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container stop should succeed. stderr: {result.stderr}"
    status = wait_for_incus_status(name, "STOPPED", timeout=120)
    assert status == "STOPPED", f"Container {name} should stop. status: {status!r}"


def test_clean_keeps_persistent(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that coi clean keeps a stopped persistent container by default.

    Flow:
    1. Start a persistent session container and stop it
    2. Launch an ephemeral container and stop it
    3. Run coi clean --force: the ephemeral one is deleted, the persistent one kept
    4. Run coi clean --force --include-persistent: the persistent one is deleted
    """
    env = write_trusted_coi_config("[container]\npersistent = true\n")
    env["COI_USE_DUMMY"] = "1"

    # === Phase 1: Persistent container, stopped ===
    persistent_name, _ = start_background_shell(coi_binary, workspace_dir, env, slot=1, debug=False)
    stop_container(coi_binary, persistent_name)

    # === Phase 2: Ephemeral container, stopped ===
    ephemeral_name = calculate_container_name(workspace_dir, 2)
    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", ephemeral_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
    stop_container(coi_binary, ephemeral_name)

    # === Phase 3: Default clean keeps the persistent container ===
    result = subprocess.run(
        [coi_binary, "clean", "--force"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"coi clean should succeed. stderr: {result.stderr}"
    assert f"  - {ephemeral_name}\n" in result.stdout, (
        f"coi clean should list the ephemeral container. stdout:\n{result.stdout}"
    )
    assert f"  - {persistent_name}" not in result.stdout, (
        f"coi clean should not list the persistent container. stdout:\n{result.stdout}"
    )
    assert (
        "stopped persistent container(s); add --include-persistent to delete them." in result.stdout
    ), f"coi clean should say it kept persistent containers. stdout:\n{result.stdout}"
    assert incus_status(ephemeral_name) == "", (
        f"Stopped ephemeral container {ephemeral_name} should be removed"
    )
    assert incus_status(persistent_name) == "STOPPED", (
        f"Stopped persistent container {persistent_name} should be kept"
    )

    # === Phase 4: --include-persistent deletes it ===
    result = subprocess.run(
        [coi_binary, "clean", "--force", "--include-persistent"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, (
        f"coi clean --include-persistent should succeed. stderr: {result.stderr}"
    )
    assert f"  - {persistent_name} (persistent)\n" in result.stdout, (
        f"The persistent container should be marked. stdout:\n{result.stdout}"
    )
    assert incus_status(persistent_name) == "", (
        f"Stopped persistent container {persistent_name} should be removed"
    )
