"""
Test for coi snapshot info - info requires snapshot name argument.

Tests that:
1. Info requires snapshot name argument
"""

import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_snapshot_info_missing_name(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that info requires snapshot name argument.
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

    # === Phase 2: Try to get info without name ===
    result = subprocess.run(
        [coi_binary, "snapshot", "info", "-c", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, "Info should fail without snapshot name"
    assert "accepts 1 arg" in result.stderr or "required" in result.stderr.lower(), (
        "Should indicate argument required"
    )

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
