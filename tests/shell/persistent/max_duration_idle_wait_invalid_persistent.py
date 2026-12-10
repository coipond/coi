"""
Test for coi shell - an invalid stop_idle_wait fails the start of coi shell (persistent
container).
"""

import os
import subprocess

from support.helpers import (
    write_idle_wait_config,
)


def test_max_duration_idle_wait_invalid_fails_start(coi_binary, cleanup_containers, workspace_dir):
    """An invalid stop_idle_wait fails coi shell with the setting named."""
    write_idle_wait_config(workspace_dir, "1h", "soon", persistent=True)
    result = subprocess.run(
        [coi_binary, "shell", "--workspace", workspace_dir, "--background", "--slot", "1"],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=workspace_dir,
        env={**os.environ, "COI_USE_DUMMY": "1"},
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0, f"an invalid stop_idle_wait must fail the start:\n{output}"
    assert 'invalid stop_idle_wait "soon"' in output, output
