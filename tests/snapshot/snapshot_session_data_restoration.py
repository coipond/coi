"""
Test for coi snapshot restore - session data (.claude/) is properly restored.

Tests that:
1. Session data (.claude/) is properly restored
"""

import json
import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_session_data_restoration(coi_binary, cleanup_containers, workspace_dir):
    """
    CRITICAL: Verify that session data (.claude/) is properly restored.

    This is the core use case for snapshots - preserving AI assistant session state.

    Flow:
    1. Launch container
    2. Create session data in /root/.claude/
    3. Create snapshot
    4. Delete .claude directory
    5. Restore snapshot
    6. Verify session data is restored
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "session-data-test"
    session_file = "/root/.claude/session.json"
    session_data = '{"session_id": "test-123", "messages": ["hello", "world"]}'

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

    # === Phase 2: Create session data ===
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "bash",
            "-c",
            f"mkdir -p /root/.claude && echo '{session_data}' > {session_file}",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Creating session data should succeed. stderr: {result.stderr}"

    # Verify session file exists with correct data
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--capture", "--", "cat", session_file],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Session file should exist"
    output = json.loads(result.stdout)
    assert "test-123" in output["stdout"], "Session file should have correct data"

    # === Phase 3: Create snapshot (with session data) ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"

    # === Phase 4: Delete entire .claude directory ===
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "rm", "-rf", "/root/.claude"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Deleting .claude should succeed. stderr: {result.stderr}"

    # Verify directory is gone
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "ls", "/root/.claude"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, ".claude directory should be deleted"

    # === Phase 5: Stop and restore snapshot ===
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

    # === Phase 6: Verify session data is fully restored ===
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--capture", "--", "cat", session_file],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Session file should be restored"
    output = json.loads(result.stdout)
    assert "test-123" in output["stdout"], "Session data should be restored with original content"
    assert "hello" in output["stdout"], "Session messages should be restored"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
