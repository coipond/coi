"""
Test for coi container exec - [exec] max_output truncates captured output.

Tests that:
1. Launch a container
2. Capture a command writing far more than the [exec] max_output budget
3. Verify stdout holds head and tail, truncated is true and the total is the
   full byte count
"""

import json
import subprocess

from support.helpers import (
    calculate_container_name,
    write_trusted_coi_config,
)


def test_exec_max_output_truncates(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that --capture keeps head and tail and reports the totals.

    Flow:
    1. Launch a container
    2. Capture `yes | head -c 1000000` under [exec] max_output = 1000
    3. Verify stdout_truncated, stdout_total_bytes and the kept length
    4. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: Launch container ===

    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"

    # === Phase 2: capture a stream past the budget ===

    env = write_trusted_coi_config("[exec]\nmax_output = 1000\n")
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            "--capture",
            container_name,
            "--",
            "sh",
            "-c",
            "yes | head -c 1000000",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )

    assert result.returncode == 0, f"Command failed: {result.stderr}"

    # === Phase 3: the kept text is head and tail, the total is the whole ===

    data = json.loads(result.stdout)
    assert data["stdout_truncated"] is True, (
        f"stdout should be truncated: {data['stdout_truncated']}"
    )
    assert data["stdout_total_bytes"] == 1000000, f"Unexpected total: {data['stdout_total_bytes']}"
    assert 1000 <= len(data["stdout"]) < 1100, f"Unexpected kept length: {len(data['stdout'])}"
    assert "bytes omitted" in data["stdout"], "the kept text should carry the omission marker"
    assert data["stderr_truncated"] is False, (
        f"stderr should not be truncated: {data['stderr_truncated']}"
    )
    assert data["stderr_total_bytes"] == 0, f"Unexpected stderr total: {data['stderr_total_bytes']}"
    assert data["exit_code"] == 0, f"Unexpected exit code: {data['exit_code']}"

    # === Phase 4: Cleanup ===

    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
