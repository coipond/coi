"""
Test for coi run - [incus] in a project config is ignored.

The [incus] section decides which Incus project holds the container and
which uid the code user maps to, so it is honored from trusted-scope config
only: a cloned repo's .coi/config.toml cannot change it.

Tests that:
1. code_uid from .coi/config.toml is not applied
2. A warning names the ignored incus.code_uid
"""

import os
import subprocess
from pathlib import Path


def test_incus_project_config_ignored(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that [incus] in a project config is ignored with a warning.

    Flow:
    1. Create .coi/config.toml with [incus] code_uid = 1001
    2. Run coi run -- id -u
    3. Verify the UID is the default 1000 and stderr has the warning
    """
    config_dir = Path(workspace_dir) / ".coi"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "config.toml").write_text("[incus]\ncode_uid = 1001\n")

    env = os.environ.copy()
    env.pop("COI_CONFIG", None)

    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "id", "-u"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
        cwd=workspace_dir,
    )

    assert result.returncode == 0, f"Run should succeed. stderr: {result.stderr}"
    assert result.stdout.strip() == "1000", (
        f"Should run with the default UID 1000, not the config's 1001. stdout: {result.stdout}"
    )
    assert "WARNING: ignoring 'incus.code_uid' in project config" in result.stderr, (
        f"Should warn that incus.code_uid was ignored. stderr: {result.stderr}"
    )
