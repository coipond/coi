"""
Test for coi snapshot restore - creating multiple snapshots and restoring to an earlier state.

Tests that:
1. Creating multiple snapshots and restoring to an earlier state
"""

import json
import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_multiple_snapshot_branching(coi_binary, cleanup_containers, workspace_dir):
    """
    Test creating multiple snapshots and restoring to an earlier state.

    This tests the branching workflow - experiment with different approaches
    and roll back to earlier checkpoints.

    Note: ZFS doesn't allow restoring to an earlier snapshot if subsequent
    snapshots exist. Must delete later snapshots first.

    Flow:
    1. Create file A, snapshot "state1"
    2. Create file B, snapshot "state2"
    3. Create file C, snapshot "state3"
    4. Delete state2 and state3 (ZFS requirement)
    5. Restore to "state1"
    6. Verify only file A exists (B and C are gone)
    """
    container_name = calculate_container_name(workspace_dir, 1)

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

    # === Phase 2: Create file A and snapshot state1 ===
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "bash",
            "-c",
            "echo 'File A' > /root/fileA.txt",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Creating file A should succeed"

    result = subprocess.run(
        [coi_binary, "snapshot", "create", "state1", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Snapshot state1 should succeed"

    # === Phase 3: Create file B and snapshot state2 ===
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "bash",
            "-c",
            "echo 'File B' > /root/fileB.txt",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Creating file B should succeed"

    result = subprocess.run(
        [coi_binary, "snapshot", "create", "state2", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Snapshot state2 should succeed"

    # === Phase 4: Create file C and snapshot state3 ===
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "bash",
            "-c",
            "echo 'File C' > /root/fileC.txt",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Creating file C should succeed"

    result = subprocess.run(
        [coi_binary, "snapshot", "create", "state3", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Snapshot state3 should succeed"

    # Verify all three files exist
    for file in ["fileA.txt", "fileB.txt", "fileC.txt"]:
        result = subprocess.run(
            [coi_binary, "container", "exec", container_name, "--", "ls", f"/root/{file}"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, f"{file} should exist before restore"

    # === Phase 5: Delete later snapshots (ZFS requirement) ===
    # ZFS doesn't allow restoring to earlier snapshot if subsequent snapshots exist
    # Delete state2 and state3 before restoring to state1
    for snap in ["state3", "state2"]:
        result = subprocess.run(
            [coi_binary, "snapshot", "delete", snap, "-c", container_name],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"Deleting {snap} should succeed"

    # === Phase 6: Restore to state1 (only file A should exist) ===
    result = subprocess.run(
        [coi_binary, "container", "stop", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Container stop should succeed"

    result = subprocess.run(
        [coi_binary, "snapshot", "restore", "state1", "-c", container_name, "-f"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Restore to state1 should succeed"

    result = subprocess.run(
        [coi_binary, "container", "start", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Container start should succeed"
    assert wait_for_container_started(coi_binary, container_name), (
        f"Container {container_name} should start"
    )

    # === Phase 7: Verify only file A exists ===
    # File A should exist
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--capture",
            "--",
            "cat",
            "/root/fileA.txt",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "File A should exist after restore to state1"
    output = json.loads(result.stdout)
    assert "File A" in output["stdout"], "File A should have original content"

    # Files B and C should NOT exist
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "ls", "/root/fileB.txt"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "File B should not exist after restore to state1"

    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "ls", "/root/fileC.txt"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "File C should not exist after restore to state1"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
