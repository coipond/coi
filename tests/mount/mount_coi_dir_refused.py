"""
Test for coi run - a mount source that contains ~/.coi or lies in it is refused.

Tests that:
1. `coi run` with a trusted config mounting the home directory (read-only too)
   exits 5 naming the mount and [security] allow_coi_dir_mounts, and creates
   no container
2. with allow_coi_dir_mounts = true the same read-only mount starts and the
   command runs
"""

import subprocess
from pathlib import Path

from support.helpers import workspace_containers, write_trusted_coi_config


def _mount_config(allow):
    security = "\n[security]\nallow_coi_dir_mounts = true\n" if allow else ""
    return '[[mounts.default]]\nhost = "~"\ncontainer = "/mnt/home"\nreadonly = true\n' + security


def test_run_mount_coi_dir_refused(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that a mount of the home directory is refused unless the setting allows it.

    Flow:
    1. Trusted config with a read-only mount of ~ : coi run exits 5 naming the
       mount and the setting, and no container exists
    2. The same config plus allow_coi_dir_mounts = true : coi run starts and
       the command exits 0
    """
    # === Phase 1: the mount is refused before the image build and any container work ===

    env = write_trusted_coi_config(_mount_config(allow=False))
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "true"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    assert result.returncode == 5, (
        f"the home-directory mount should be refused with exit 5. stderr: {result.stderr}"
    )
    assert "allow_coi_dir_mounts" in result.stderr, (
        f"the error should name the setting. stderr: {result.stderr}"
    )
    assert str(Path.home()) in result.stderr, (
        f"the error should name the mount source. stderr: {result.stderr}"
    )
    assert not workspace_containers(workspace_dir), "the refused launch created a container"

    # === Phase 2: the setting allows the read-only mount ===

    env = write_trusted_coi_config(_mount_config(allow=True))
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "true"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    assert result.returncode == 0, (
        f"with allow_coi_dir_mounts = true the run should succeed. stderr: {result.stderr}"
    )
