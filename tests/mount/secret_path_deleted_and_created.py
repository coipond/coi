"""
Test for coi shell - a secret_paths file deleted and created again stays hidden

Tests that:
1. A detached session masks .env
2. The host deletes .env and creates it again
3. The container reads an empty, read-only .env again and keeps running
"""

import subprocess
from pathlib import Path

from support.helpers import (
    assert_env_masked,
    calculate_container_name,
    make_workspace_writable,
    wait_for_secrets_rehidden,
)


def test_secret_path_deleted_and_created(coi_binary, workspace_dir, cleanup_containers):
    # === Phase 1: detached session with a masked .env ===
    ws = Path(workspace_dir)
    (ws / ".env").write_text("TOKEN=first\n")
    coi = ws / ".coi"
    coi.mkdir(exist_ok=True)
    (coi / "config.toml").write_text('[security]\nsecret_paths = [".env"]\n')
    make_workspace_writable(workspace_dir)
    name = calculate_container_name(workspace_dir, 1)

    result = subprocess.run(
        [coi_binary, "shell", "--background", "--workspace", workspace_dir, "--slot", "1"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, f"coi shell --background failed: {result.stderr}"
    assert_env_masked(coi_binary, name)

    # === Phase 2: delete the file and create it again ===
    (ws / ".env").unlink()
    (ws / ".env").write_text("TOKEN=second\n")
    wait_for_secrets_rehidden(name)

    # === Phase 3: hidden in the container, untouched on the host ===
    assert_env_masked(coi_binary, name)
    assert (ws / ".env").read_text() == "TOKEN=second\n"
