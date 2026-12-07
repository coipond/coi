"""
Test for coi snapshot list - listing snapshots in JSON format when there are none.

Tests that:
1. Listing snapshots in JSON format when there are none
"""

import json
import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_list_empty_json(coi_binary, cleanup_containers, workspace_dir):
    """
    Test listing snapshots in JSON format when there are none.

    Flow:
    1. Launch a container
    2. List snapshots in JSON (without creating any)
    3. Verify empty JSON array
    4. Cleanup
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

    # === Phase 2: List snapshots in JSON (should be empty) ===
    result = subprocess.run(
        [coi_binary, "snapshot", "list", "-c", container_name, "--format", "json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot list should succeed. stderr: {result.stderr}"

    # Parse and verify JSON
    data = json.loads(result.stdout)
    assert data["container"] == container_name, "Container name should match"
    assert data["snapshots"] == [] or data["snapshots"] is None or len(data["snapshots"]) == 0, (
        "Snapshots should be empty"
    )

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
