"""
Test for coi snapshot create - auto-resolving container when exactly one exists for workspace.

Tests that:
1. Auto-resolving container when exactly one exists for workspace
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_auto_resolve_single_container(coi_binary, cleanup_containers, workspace_dir):
    """
    Test auto-resolving container when exactly one exists for workspace.

    Flow:
    1. Launch a container for the workspace
    2. Create a snapshot without specifying --container
    3. Verify snapshot is created for correct container
    4. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "auto-resolve-test"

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

    # === Phase 2: Create snapshot without --container flag ===
    # Change to workspace directory so container resolution works
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-w", workspace_dir],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=workspace_dir,
    )
    assert result.returncode == 0, (
        f"Snapshot create should auto-resolve container. stderr: {result.stderr}"
    )
    assert f"Created snapshot '{snapshot_name}'" in result.stderr, (
        "Should confirm snapshot creation"
    )

    # === Phase 3: Verify snapshot exists for correct container ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"
    assert snapshot_name in result.stdout, "Snapshot should exist for resolved container"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
