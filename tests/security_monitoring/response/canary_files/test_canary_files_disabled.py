"""
Test for coi run - canary_files = false plants nothing.

Tests that:
1. With monitoring on and canary_files off, no canary file exists
2. user.coi.canaries is not set
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    wait_for_incus_status,
    write_trusted_coi_config,
)
from support.monitoring import CANARY_PROBE, canary_config, recorded_canaries


def test_canary_files_disabled(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. coi run with canary_files = false in a persistent container, listing
       the canary files
    2. Check that none is listed and none is recorded
    """
    # === Phase 1: Run ===
    container_name = calculate_container_name(workspace_dir, 1)
    config = "[container]\npersistent = true\n\n" + canary_config(canary_files="false")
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
        env=write_trusted_coi_config(config),
    )
    assert result.returncode == 0, result.stderr

    # === Phase 2: Check ===
    assert result.stdout.strip() == "probe-done", result.stdout
    assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"
    assert recorded_canaries(container_name) == {}
