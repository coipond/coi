"""
Test for coi snapshot create - snapshot fails when multiple containers exist for workspace.

Tests that:
1. Snapshot fails when multiple containers exist for workspace
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_multiple_containers_requires_flag(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that snapshot fails when multiple containers exist for workspace.

    Flow:
    1. Launch two containers for the workspace (slots 1 and 2)
    2. Try to create snapshot without --container
    3. Verify error about multiple containers
    4. Create snapshot with explicit --container
    5. Cleanup
    """
    container1 = calculate_container_name(workspace_dir, 1)
    container2 = calculate_container_name(workspace_dir, 2)
    snapshot_name = "multi-container-test"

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

    # === Phase 2: Try to create snapshot without --container ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-w", workspace_dir],
        capture_output=True,
        text=True,
        timeout=30,
        cwd=workspace_dir,
    )
    assert result.returncode != 0, "Should fail when multiple containers exist"
    assert "multiple" in result.stderr.lower() or "use --container" in result.stderr.lower(), (
        "Should mention multiple containers and suggest --container flag"
    )

    # === Phase 3: Create snapshot with explicit --container ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container1, "-w", workspace_dir],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=workspace_dir,
    )
    assert result.returncode == 0, (
        f"Snapshot should succeed with explicit container. stderr: {result.stderr}"
    )

    # Verify snapshot was created for correct container
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container1],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert snapshot_name in result.stdout, "Snapshot should exist for specified container"

    # Verify snapshot doesn't exist for other container
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container2],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert snapshot_name not in result.stdout, "Snapshot should not exist for other container"

    # === Cleanup ===
    for container in [container1, container2]:
        subprocess.run(
            [coi_binary, "container", "delete", container, "--force"],
            capture_output=True,
            timeout=30,
        )
