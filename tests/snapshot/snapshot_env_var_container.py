"""
Test for coi snapshot create - COI_CONTAINER environment variable is used.

Tests that:
1. COI_CONTAINER environment variable is used
"""

import os
import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_env_var_container(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that COI_CONTAINER environment variable is used.

    Flow:
    1. Launch a container
    2. Set COI_CONTAINER env var
    3. Create snapshot without --container flag
    4. Verify snapshot is created for env var container
    5. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "env-var-test"

    # === Phase 1: Launch container ===
    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
    assert wait_for_container_started(coi_binary, container_name), (
        f"Container {container_name} should start"
    )

    # === Phase 2: Create snapshot with COI_CONTAINER env var ===
    env = os.environ.copy()
    env["COI_CONTAINER"] = container_name

    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert result.returncode == 0, (
        f"Snapshot create should use COI_CONTAINER env var. stderr: {result.stderr}"
    )

    # === Phase 3: Verify snapshot exists ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert snapshot_name in result.stdout, "Snapshot should exist for env var container"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
