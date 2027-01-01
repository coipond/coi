"""
Test for coi run - no canary files in a container with the guest API on.

Tests that:
1. A reused container whose security.guestapi is on gets no canary file
2. user.coi.canaries is not set there
3. coi prints a warning and still runs the command
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    wait_for_incus_status,
    write_trusted_coi_config,
)
from support.monitoring import CANARY_PROBE, canary_config, recorded_canaries


def test_canary_files_guest_api_on(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Create a persistent container with canary_files = false
    2. Turn its guest API on
    3. Run again with canary_files = true, listing the canary files
    4. Check that none is listed or recorded, and that coi says why
    """
    container_name = calculate_container_name(workspace_dir, 1)

    def run(canary_files):
        result = subprocess.run(
            [
                coi_binary,
                "run",
                "--workspace",
                workspace_dir,
                "--slot",
                "1",
                "--",
                "bash",
                "-c",
                f"{CANARY_PROBE}; echo probe-done",
            ],
            capture_output=True,
            text=True,
            timeout=240,
            env=write_trusted_coi_config(
                "[container]\npersistent = true\n\n" + canary_config(canary_files=canary_files)
            ),
        )
        assert result.returncode == 0, result.stderr
        assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"
        return result

    # === Phase 1: Create the container ===
    run("false")

    # === Phase 2: Turn the guest API on ===
    subprocess.run(
        ["incus", "config", "set", container_name, "security.guestapi=true"],
        check=True,
        capture_output=True,
        timeout=30,
    )

    # === Phase 3: Run with canary files on ===
    result = run("true")

    # === Phase 4: Check ===
    assert result.stdout.strip() == "probe-done", result.stdout
    assert recorded_canaries(container_name) == {}
    warning = "Warning: no canary files planted: the container has the Incus guest API on"
    assert result.stderr.count(warning) == 1, result.stderr
