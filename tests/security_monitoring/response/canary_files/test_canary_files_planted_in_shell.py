"""
Test for coi shell - canary files are planted with the right mode and owner.

Tests that:
1. With monitoring and canary_files on, the three built-in canary files exist,
   mode 0600, owned by the code user
2. user.coi.canaries lists exactly these files with the hash of their content
"""

from support.helpers import exec_as_code_user
from support.monitoring import (
    CANARY_PATHS,
    CANARY_PROBE,
    canary_config,
    monitored_shell,
    probed_canary_hashes,
    wait_for_recorded_canaries,
)


def test_canary_files_planted_in_shell(test_workspace, coi_binary):
    """
    Flow:
    1. Start a monitored coi shell with canary_files = true
    2. Wait until coi has recorded the canary files on the container
    3. Check mode, owner and hash of each file as the code user, and compare
       the hashes with the record
    """
    # === Phase 1: Start the session ===
    with monitored_shell(test_workspace, coi_binary, 5, canary_config(canary_files="true")) as (
        container_name,
        _,
    ):
        # === Phase 2: Wait for the record ===
        recorded = wait_for_recorded_canaries(container_name)

        # === Phase 3: Check the files ===
        probe = exec_as_code_user(container_name, "bash", "-c", CANARY_PROBE)
        for path in CANARY_PATHS:
            assert f"600 code:code {path}\n" in probe.stdout, f"{path}: {probe}"

        hashes = probed_canary_hashes(probe.stdout)
        assert sorted(hashes) == sorted(CANARY_PATHS), probe
        assert recorded == hashes
