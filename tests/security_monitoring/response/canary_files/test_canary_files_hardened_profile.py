"""
Test for coi run - the hardened profile plants the canary files.

Tests that:
1. coi run --profile hardened, with no canary setting of the user, finds the
   three built-in canary files, mode 0600, owned by the code user
"""

import subprocess

from support.monitoring import CANARY_PATHS


def test_canary_files_hardened_profile(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. coi run --profile hardened, printing mode and owner of the canary files
    2. Check each line
    """
    # === Phase 1: Run ===
    result = subprocess.run(
        [
            coi_binary,
            "run",
            "--workspace",
            workspace_dir,
            "--profile",
            "hardened",
            "--",
            "stat",
            "-c",
            "%a %U:%G %n",
            *CANARY_PATHS,
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr

    # === Phase 2: Check ===
    assert result.stdout.splitlines() == [f"600 code:code {p}" for p in CANARY_PATHS]
