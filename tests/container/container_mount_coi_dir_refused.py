"""
Test for coi container mount - a source that contains ~/.coi or lies in it is refused.

Tests that:
1. `coi container mount` with a source that is ~/.coi exits 5 (config error,
   not the container-not-found 4: the check runs before Incus) naming the
   setting
2. with allow_coi_dir_mounts = true in trusted config the same call reaches
   Incus and exits 4 for the missing container
"""

import os
import subprocess

from support.helpers import write_trusted_coi_config


def test_container_mount_coi_dir_refused(coi_binary):
    """
    Test that a coi-dir mount source is refused before Incus is asked.

    Flow:
    1. coi container mount <missing> with source ~/.coi : exit 5 naming the
       setting
    2. the same with allow_coi_dir_mounts = true : exit 4 (container missing),
       so the check was skipped
    """
    # === Phase 1: refused before Incus ===

    coi_dir = os.path.join(os.path.expanduser("~"), ".coi")
    result = subprocess.run(
        [coi_binary, "container", "mount", "coi-missing-xyz", "data", coi_dir, "/mnt/x"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 5, (
        f"the ~/.coi source should be refused with exit 5. stderr: {result.stderr}"
    )
    assert "allow_coi_dir_mounts" in result.stderr, (
        f"the error should name the setting. stderr: {result.stderr}"
    )

    # === Phase 2: the setting skips the check ===

    env = write_trusted_coi_config("[security]\nallow_coi_dir_mounts = true\n")
    result = subprocess.run(
        [coi_binary, "container", "mount", "coi-missing-xyz", "data", coi_dir, "/mnt/x"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert result.returncode == 4, (
        f"with the setting the call should reach Incus and exit 4 for the missing "
        f"container. stderr: {result.stderr}"
    )
