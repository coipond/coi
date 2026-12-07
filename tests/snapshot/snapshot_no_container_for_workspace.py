"""
Test for coi snapshot create - snapshot fails when no container exists for workspace.

Tests that:
1. Snapshot fails when no container exists for workspace
"""

import subprocess


def test_snapshot_no_container_for_workspace(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that snapshot fails when no container exists for workspace.

    Flow:
    1. Try to create snapshot without launching container first
    2. Verify error message about no containers
    """
    result = subprocess.run(
        [coi_binary, "snapshot", "create", "test-snap", "-w", workspace_dir],
        capture_output=True,
        text=True,
        timeout=30,
        cwd=workspace_dir,
    )
    assert result.returncode != 0, "Should fail when no containers exist for workspace"
    assert (
        "no coi containers found" in result.stderr.lower() or "not found" in result.stderr.lower()
    ), "Should mention no containers found"
