"""
Test for coi shutdown --all - leaves a coi container outside the run's prefix alone.

Tests that:
1. Launch a container of this run next to a running `coi-<hex>-1` container
   that is outside the run's COI_CONTAINER_PREFIX
2. Shutdown all with --all --force
3. Verify this run's container is deleted
4. Verify the other container is still RUNNING
"""

import subprocess

from support.helpers import calculate_container_name, incus_status


def test_shutdown_all_spares_other_prefix(
    coi_binary, cleanup_containers, workspace_dir, other_coi_container
):
    container_name = calculate_container_name(workspace_dir, 1)

    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
    assert incus_status(other_coi_container) == "RUNNING"

    result = subprocess.run(
        [coi_binary, "shutdown", "--all", "--force"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, f"Shutdown --all should succeed. stderr: {result.stderr}"

    combined_output = result.stdout + result.stderr
    assert other_coi_container not in combined_output, (
        f"shutdown --all must not name {other_coi_container}:\n{combined_output}"
    )

    result = subprocess.run(
        [coi_binary, "container", "exists", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, (
        f"Container {container_name} should not exist after shutdown --all"
    )

    assert incus_status(other_coi_container) == "RUNNING", (
        f"shutdown --all must leave {other_coi_container} running"
    )
