"""
Test for coi snapshot info - showing snapshot info in JSON format.

Tests that:
1. Showing snapshot info in JSON format
"""

import json
import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_info_json_format(coi_binary, cleanup_containers, workspace_dir):
    """
    Test showing snapshot info in JSON format.

    Flow:
    1. Launch a container
    2. Create a snapshot
    3. Show info in JSON format
    4. Verify JSON structure
    5. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "json-info-test"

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

    # === Phase 2: Create snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Snapshot create should succeed. stderr: {result.stderr}"

    # === Phase 3: Show info in JSON format ===
    result = subprocess.run(
        [coi_binary, "snapshot", "info", snapshot_name, "-c", container_name, "--format", "json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot info should succeed. stderr: {result.stderr}"

    # Parse and verify JSON
    data = json.loads(result.stdout)
    assert "container" in data, "JSON should have container field"
    assert "snapshot" in data, "JSON should have snapshot field"
    assert data["container"] == container_name, "Container name should match"
    assert data["snapshot"]["name"] == snapshot_name, "Snapshot name should match"
    assert "created_at" in data["snapshot"], "Snapshot should have created_at"
    assert "stateful" in data["snapshot"], "Snapshot should have stateful field"
    assert data["snapshot"]["stateful"] is False, "Snapshot should not be stateful (default)"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
