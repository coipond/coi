"""
Test for coi container start - a replaced secret_paths file stays hidden

Tests that:
1. A persistent container with a masked .env is stopped
2. coi container start starts it without a session
3. A host rename puts a new file at .env
4. The container reads an empty, read-only .env again and keeps running
"""

import subprocess
from pathlib import Path

from support.helpers import (
    assert_env_masked,
    calculate_container_name,
    make_workspace_writable,
    wait_for_incus_status,
    wait_for_secrets_rehidden,
)


def test_secret_path_replaced_after_container_start(coi_binary, workspace_dir, cleanup_containers):
    # === Phase 1: persistent container with a masked .env, stopped ===
    ws = Path(workspace_dir)
    (ws / ".env").write_text("TOKEN=first\n")
    coi = ws / ".coi"
    coi.mkdir(exist_ok=True)
    (coi / "config.toml").write_text(
        '[container]\npersistent = true\n\n[security]\nsecret_paths = [".env"]\n'
    )
    make_workspace_writable(workspace_dir)
    name = calculate_container_name(workspace_dir, 1)

    result = subprocess.run(
        [coi_binary, "shell", "--background", "--workspace", workspace_dir, "--slot", "1"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, f"coi shell --background failed: {result.stderr}"
    stopped = subprocess.run(
        [coi_binary, "container", "stop", name], capture_output=True, text=True, timeout=120
    )
    assert stopped.returncode == 0, f"coi container stop failed: {stopped.stderr}"
    assert wait_for_incus_status(name, "STOPPED") == "STOPPED"

    # === Phase 2: start it without a session ===
    started = subprocess.run(
        [coi_binary, "container", "start", name], capture_output=True, text=True, timeout=180
    )
    assert started.returncode == 0, f"coi container start failed: {started.stderr}"
    assert_env_masked(coi_binary, name)

    # === Phase 3: replace the file on the host ===
    (ws / ".env.new").write_text("TOKEN=second\n")
    (ws / ".env.new").rename(ws / ".env")
    wait_for_secrets_rehidden(name)

    # === Phase 4: hidden in the container ===
    assert_env_masked(coi_binary, name)
