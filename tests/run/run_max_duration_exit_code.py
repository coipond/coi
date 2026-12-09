"""
Test for coi run - a command stopped at max_duration exits 124.

Tests that:
1. A command that outlives [limits.runtime] max_duration is stopped
2. coi run exits 124, not the command's own code
3. stderr says the command was stopped at max_duration
"""

import subprocess
from pathlib import Path


def test_run_max_duration_exit_code(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that a run stopped at max_duration exits 124.

    Flow:
    1. Write a workspace config with max_duration = "5s"
    2. Run a command that outlives the limit
    3. Verify exit code 124 (max_duration) and the stop line on stderr
    """
    # === Phase 1: Config ===
    config_dir = Path(workspace_dir) / ".coi"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "config.toml").write_text('[limits.runtime]\nmax_duration = "5s"\n')

    # === Phase 2: Run past the limit ===
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "sleep", "60"],
        capture_output=True,
        text=True,
        timeout=120,
    )

    # === Phase 3: Verify ===
    # 124: coi stopped the container at max_duration (timeout(1)'s code).
    assert result.returncode == 124, (
        f"Should exit 124 at max_duration. Got: {result.returncode}. stderr: {result.stderr}"
    )
    assert "Command stopped: max_duration reached" in result.stderr, f"stderr: {result.stderr}"
    assert "Command exited with code" not in result.stderr, f"stderr: {result.stderr}"
