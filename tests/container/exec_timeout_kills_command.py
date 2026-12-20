"""
Test for coi container exec - [exec] timeout stops a hung command.

Tests that:
1. Launch a container
2. Run a command that sleeps far past the [exec] timeout
3. Verify coi exits 124 and names the [exec] timeout
4. Verify the command's processes are gone from the container
"""

import subprocess
import time

from support.helpers import (
    calculate_container_name,
    exec_in,
    write_trusted_coi_config,
)


def test_exec_timeout_kills_command(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that a command past [exec] timeout is stopped and its tree dies.

    Flow:
    1. Launch a container
    2. Run `sleep 301 & sleep 302` under [exec] timeout = "2s"
    3. Verify coi exits 124 and says the [exec] timeout stopped it
    4. Poll until pgrep finds no sleep of that command left in the container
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

    # === Phase 2: the [exec] timeout stops the hung command ===

    env = write_trusted_coi_config('[exec]\ntimeout = "2s"\n')
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "sh",
            "-c",
            "sleep 301 & sleep 302",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )

    assert result.returncode == 124, (
        f"the timed-out exec should exit 124, got {result.returncode}. stderr: {result.stderr}"
    )
    combined = result.stdout + result.stderr
    assert "[exec] timeout" in combined, f"coi should name the [exec] timeout. output: {combined}"

    # === Phase 3: the command's process tree is gone from the container ===

    # The pattern cannot match this probe's own command line: the regex
    # needs sleep 301 or sleep 302, the probe carries the bracketed form.
    deadline = time.monotonic() + 30
    while True:
        rc, out = exec_in(coi_binary, container_name, "pgrep -f 'sleep 30[12]'")
        if rc == 1:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the timed-out command survived in the container: {out}")
        time.sleep(1)

    # === Phase 4: Cleanup ===

    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
