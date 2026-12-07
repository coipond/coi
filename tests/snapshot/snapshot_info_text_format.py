"""
Test for coi snapshot info - showing snapshot info in text format.

Tests that:
1. Showing snapshot info in text format
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_info_text_format(coi_binary, cleanup_containers, workspace_dir):
    """
    Test showing snapshot info in text format.

    Flow:
    1. Launch a container
    2. Create a snapshot
    3. Show info in text format
    4. Verify output contains key fields
    5. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "info-test"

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

    # === Phase 3: Show info in text format ===
    result = subprocess.run(
        [coi_binary, "snapshot", "info", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Snapshot info should succeed. stderr: {result.stderr}"

    # Verify text format output
    assert f"Snapshot: {snapshot_name}" in result.stdout, "Should show snapshot name"
    assert f"Container: {container_name}" in result.stdout, "Should show container name"
    assert "Created:" in result.stdout, "Should show creation time"
    assert "Stateful:" in result.stdout, "Should show stateful status"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
