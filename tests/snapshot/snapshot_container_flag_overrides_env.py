"""
Test for coi snapshot list - --container flag takes precedence over COI_CONTAINER env var.

Tests that:
1. --container flag takes precedence over COI_CONTAINER env var
"""

import os
import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_container_flag_overrides_env(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that --container flag takes precedence over COI_CONTAINER env var.

    Flow:
    1. Launch two containers
    2. Set COI_CONTAINER to one container
    3. Create snapshot with --container pointing to different container
    4. Verify snapshot is created for container from flag, not env var
    5. Cleanup
    """
    container1 = calculate_container_name(workspace_dir, 1)
    container2 = calculate_container_name(workspace_dir, 2)
    snapshot_name = "override-test"

    # === Phase 1: Launch two containers ===
    for container in [container1, container2]:
        result = subprocess.run(
            [coi_binary, "container", "launch", "coi-default", container],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, (
            f"Container {container} launch should succeed. stderr: {result.stderr}"
        )
        assert wait_for_container_started(coi_binary, container), (
            f"Container {container} should start"
        )

    # === Phase 2: Create snapshot with flag overriding env ===
    env = os.environ.copy()
    env["COI_CONTAINER"] = container1  # Env points to container1

    result = subprocess.run(
        [
            coi_binary,
            "snapshot",
            "create",
            snapshot_name,
            "-c",
            container2,
        ],  # Flag points to container2
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"

    # === Phase 3: Verify snapshot is on container2 (from flag), not container1 (from env) ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container2],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert snapshot_name in result.stdout, "Snapshot should exist for container from flag"

    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container1],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert snapshot_name not in result.stdout, (
        "Snapshot should not exist for container from env var"
    )

    # === Cleanup ===
    for container in [container1, container2]:
        subprocess.run(
            [coi_binary, "container", "delete", container, "--force"],
            capture_output=True,
            timeout=30,
        )
