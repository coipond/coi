"""
Test for coi container exec - --capture reports a failed command's raw stderr.

Tests that:
1. Launch a container
2. Execute a command with --capture that writes to stderr and exits 3
3. Verify stderr holds the stream, exit_code is 3 and error the error text
"""

import json
import subprocess

from support.helpers import calculate_container_name


def test_exec_capture_stderr_on_failure(coi_binary, cleanup_containers, workspace_dir):
    """Test that stderr holds the stream and error the Go error text."""
    container_name = calculate_container_name(workspace_dir, 1)

    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"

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
            "echo err >&2; exit 3",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0, f"Command failed: {result.stderr}"

    data = json.loads(result.stdout)
    assert data["stdout"] == "", f"Unexpected stdout: {data['stdout']}"
    assert data["stderr"] == "err\n", f"Unexpected stderr: {data['stderr']}"
    assert data["exit_code"] == 3, f"Unexpected exit code: {data['exit_code']}"
    assert data["error"] == "exit status 3: err", f"Unexpected error: {data['error']}"

    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
