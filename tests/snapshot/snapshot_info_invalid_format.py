"""
Test for coi snapshot info - invalid format value is rejected.

Tests that:
1. Invalid format value is rejected
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_info_invalid_format(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that invalid format value is rejected.
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "format-test"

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

    # === Phase 3: Try invalid format ===
    result = subprocess.run(
        [
            coi_binary,
            "snapshot",
            "info",
            snapshot_name,
            "-c",
            container_name,
            "--format",
            "invalid",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Invalid format should fail"
    assert "invalid format" in result.stderr.lower(), "Should mention invalid format"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
