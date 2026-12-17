"""
Test for the VM backend - an Incus older than 7.7 is refused.

7.7 is the only version the VM backend is verified on. An `incus` that reports
7.6 in front of the real one on PATH makes `coi run` refuse before it launches
anything; the message names both versions.
"""

import os
import shutil
import stat
from pathlib import Path

from support.vm import coi_run, vm_env

WRAPPER = """#!/bin/sh
# Report an old server for `incus version`, anything else goes to the real incus.
for a in "$@"; do
  if [ "$a" = "version" ]; then
    printf 'Client version: 7.6\\nServer version: 7.6\\n'
    exit 0
  fi
done
exec {real} "$@"
"""


def test_vm_incus_below_minimum_refused(coi_binary, workspace_dir, cleanup_vms, tmp_path):
    real = shutil.which("incus")
    assert real, "incus is not installed"
    bindir = tmp_path / "fake-incus"
    bindir.mkdir()
    wrapper = bindir / "incus"
    wrapper.write_text(WRAPPER.format(real=real))
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    env = {**vm_env(), "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"}

    result = coi_run(coi_binary, workspace_dir, env, "true", timeout=60)

    assert result.returncode != 0, f"coi run accepted Incus 7.6.\n{result.stderr}"
    assert "7.7" in result.stderr and "7.6" in result.stderr, (
        f"the message should name the minimum and the installed version:\n{result.stderr}"
    )
    assert "Launching container" not in result.stderr
    assert not Path(workspace_dir, "guest-file.txt").exists()
