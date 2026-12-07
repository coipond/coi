"""
Test for coi snapshot restore - workspace files are NOT included in snapshots.

Tests that:
1. Workspace files are NOT included in snapshots
"""

import json
import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_workspace_files_not_in_snapshot(coi_binary, cleanup_containers, workspace_dir):
    """
    CRITICAL: Verify that workspace files are NOT included in snapshots.

    Workspace is mounted into container, not part of container filesystem.
    Changes to /workspace should persist independently of snapshot restore.

    Flow:
    1. Launch container with workspace mounted
    2. Create file in /workspace
    3. Create snapshot
    4. Delete file from /workspace
    5. Restore snapshot
    6. Verify file is STILL GONE (workspace not affected by snapshot)
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "workspace-test"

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

    # === Phase 2: Mount workspace into container ===
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "mount",
            container_name,
            "workspace",
            workspace_dir,
            "/workspace",
            "--shift",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Workspace mount should succeed. stderr: {result.stderr}"

    # === Phase 3: Create file in /workspace (mounted directory) ===
    workspace_file = "/workspace/test-workspace-file.txt"
    workspace_content = "This file is in mounted workspace"

    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "bash",
            "-c",
            f"echo '{workspace_content}' > {workspace_file}",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, (
        f"Creating workspace file should succeed. stderr: {result.stderr}"
    )

    # Verify file exists in workspace
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--capture", "--", "cat", workspace_file],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Workspace file should exist"
    output = json.loads(result.stdout)
    assert workspace_content in output["stdout"], "Workspace file should have content"

    # === Phase 4: Create snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"

    # === Phase 5: Delete file from /workspace ===
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "rm", workspace_file],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, (
        f"Deleting workspace file should succeed. stderr: {result.stderr}"
    )

    # Verify file is gone
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "ls", workspace_file],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Workspace file should be deleted"

    # === Phase 6: Stop and restore snapshot ===
    result = subprocess.run(
        [coi_binary, "container", "stop", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Container stop should succeed. stderr: {result.stderr}"

    result = subprocess.run(
        [coi_binary, "snapshot", "restore", snapshot_name, "-c", container_name, "-f"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot restore should succeed. stderr: {result.stderr}"

    result = subprocess.run(
        [coi_binary, "container", "start", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Container start should succeed. stderr: {result.stderr}"
    assert wait_for_container_started(coi_binary, container_name), (
        f"Container {container_name} should start"
    )

    # === Phase 7: Verify workspace file is STILL GONE ===
    # This proves workspace is NOT part of snapshot
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "ls", workspace_file],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, (
        "Workspace file should still be gone - workspace not included in snapshot"
    )

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
