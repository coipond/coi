"""
Test for coi container exec - propagates exit code from failed command.

Tests that:
1. Launch a container
2. Execute commands that fail with codes 42, 1, 3 and 127
3. Verify each exit code is propagated
"""

import subprocess
import time

from support.helpers import (
    calculate_container_name,
)


def test_exec_failed_command(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that exit codes from failed commands are propagated.

    Flow:
    1. Launch a container
    2. Execute commands that fail with exit 42, exit 1, exit 3
    3. Verify each exit code is returned
    4. Execute a command that does not exist and verify exit 127
    5. Cleanup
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

    time.sleep(3)

    # === Phase 2: Execute failing commands ===

    for code in (42, 1, 3):
        result = subprocess.run(
            [coi_binary, "container", "exec", container_name, "--", "sh", "-c", f"exit {code}"],
            capture_output=True,
            text=True,
            timeout=30,
        )

        assert result.returncode == code, (
            f"Command exiting {code} should make coi exit {code}, "
            f"got {result.returncode}. stderr: {result.stderr}"
        )

    # === Phase 3: Test command not found ===

    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "nonexistent-command-12345"],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 127, (
        f"Non-existent command should exit 127, got {result.returncode}. stderr: {result.stderr}"
    )

    # === Phase 4: Cleanup ===

    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
