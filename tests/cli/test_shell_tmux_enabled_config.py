"""
Test for the [shell.tmux] enabled config option in coi shell.

Tests that:
1. enabled = false in config causes shell to run in direct mode (no tmux)
2. the removed --tmux flag fails as an unknown flag
3. enabled = true (default) causes shell to use tmux mode

Tmux mode is config-driven only: config-shaped settings live in
config/profiles, not flags.
"""

import subprocess
from pathlib import Path


def test_tmux_disabled_config_runs_direct_mode(coi_binary, workspace_dir, cleanup_containers):
    """
    When [shell.tmux] enabled = false, coi shell should run in Direct mode.

    --background is a tmux concept and is not used here. Instead, we run in
    direct mode and feed "exit" to bash via stdin so the session terminates.
    """
    config_dir = Path(workspace_dir) / ".coi"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "config.toml").write_text("""
[shell.tmux]
enabled = false
""")

    result = subprocess.run(
        [coi_binary, "shell", "--workspace", workspace_dir, "--debug"],
        input="exit\n",
        capture_output=True,
        text=True,
        timeout=120,
    )

    combined = result.stdout + result.stderr
    assert "Mode: Direct" in combined, (
        f"Expected 'Mode: Direct' with [shell.tmux] enabled = false. Output:\n{combined}"
    )
    assert (
        "Mode: Interactive (tmux)" not in combined and "Mode: Background (tmux)" not in combined
    ), f"Expected no tmux mode with [shell.tmux] enabled = false. Output:\n{combined}"


def test_tmux_flag_is_unknown(coi_binary, workspace_dir, cleanup_containers):
    """
    The removed --tmux flag fails as an unknown flag.
    """
    result = subprocess.run(
        [coi_binary, "shell", "--workspace", workspace_dir, "--tmux=false"],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode != 0, "removed --tmux flag must fail"
    assert "unknown flag: --tmux" in result.stderr, (
        f"want unknown-flag error, got:\n{result.stderr}"
    )


def test_tmux_enabled_config_default(coi_binary, workspace_dir, cleanup_containers):
    """
    [shell.tmux] enabled = true (explicit or default) runs in tmux mode.
    """
    config_dir = Path(workspace_dir) / ".coi"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "config.toml").write_text("""
[shell.tmux]
enabled = true
""")

    result = subprocess.run(
        [coi_binary, "shell", "--workspace", workspace_dir, "--background", "--debug"],
        capture_output=True,
        text=True,
        timeout=60,
    )

    combined = result.stdout + result.stderr
    assert result.returncode == 0, f"Shell should start successfully. Output:\n{combined}"
    assert "Direct" not in combined, (
        f"Expected tmux mode (not direct) with [shell.tmux] enabled = true. Output:\n{combined}"
    )
