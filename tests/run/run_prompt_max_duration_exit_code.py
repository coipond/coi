"""
Test for coi run - an agent stopped at max_duration exits 124.

Tests that:
1. A headless agent (--prompt) that outlives [limits.runtime] max_duration is stopped
2. coi run exits 124, not the agent's own code
3. stderr says the agent was stopped at max_duration

The agent is a `[tool] binary` stub in the workspace (bind-mounted into the
container). COI_USE_DUMMY is removed from the environment: it swaps argv[0] for
the dummy stub and would bypass `binary`.
"""

import subprocess
from pathlib import Path

from support.helpers import write_trusted_coi_config, write_workspace_container_config


def test_run_prompt_max_duration_exit_code(
    coi_binary, cleanup_containers, workspace_dir, dummy_image
):
    """
    Test that a prompt run stopped at max_duration exits 124.

    Flow:
    1. Write a claude stub that sleeps 60s, and max_duration = "5s"
    2. Run coi run --prompt
    3. Verify exit code 124 (max_duration) and the stop line on stderr
    """
    # === Phase 1: Stub agent and config ===
    write_workspace_container_config(workspace_dir, image=dummy_image)
    stub = Path(workspace_dir) / "fake-claude.sh"
    stub.write_text("#!/bin/sh\nsleep 60\n")
    stub.chmod(0o755)
    env = write_trusted_coi_config(
        '[tool]\nname = "claude"\nbinary = "/workspace/fake-claude.sh"\n\n'
        '[limits.runtime]\nmax_duration = "5s"\n'
    )
    env.pop("COI_USE_DUMMY", None)

    # === Phase 2: Run past the limit ===
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--prompt", "wait"],
        capture_output=True,
        text=True,
        timeout=180,
        stdin=subprocess.DEVNULL,
        env=env,
    )

    # === Phase 3: Verify ===
    # 124: coi stopped the container at max_duration (timeout(1)'s code).
    assert result.returncode == 124, (
        f"Should exit 124 at max_duration. Got: {result.returncode}. stderr: {result.stderr}"
    )
    assert "Agent stopped: max_duration reached" in result.stderr, f"stderr: {result.stderr}"
    assert "Agent exited with code" not in result.stderr, f"stderr: {result.stderr}"
