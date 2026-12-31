"""
Test for coi run - a restarted persistent container keeps its canary files.

Tests that:
1. The second run in the same container finds the same canary content
2. user.coi.canaries does not change
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    wait_for_incus_status,
    write_trusted_coi_config,
)
from support.monitoring import (
    CANARY_PATHS,
    CANARY_PROBE,
    canary_config,
    probed_canary_hashes,
    recorded_canaries,
)


def test_canary_files_kept_on_restart(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. coi run in a persistent container plants and records the canary files
    2. coi run restarts the container
    3. The files and the record are the same as before
    """
    container_name = calculate_container_name(workspace_dir, 1)
    env = write_trusted_coi_config(
        "[container]\npersistent = true\n\n" + canary_config(canary_files="true")
    )

    def run():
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
                CANARY_PROBE,
            ],
            capture_output=True,
            text=True,
            timeout=240,
            env=env,
        )
        assert result.returncode == 0, result.stderr
        assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"
        return probed_canary_hashes(result.stdout), recorded_canaries(container_name)

    # === Phase 1: Plant ===
    planted, recorded = run()
    assert sorted(planted) == sorted(CANARY_PATHS)
    assert recorded == planted

    # === Phase 2: Restart ===
    planted_again, recorded_again = run()

    # === Phase 3: Compare ===
    assert planted_again == planted
    assert recorded_again == recorded
