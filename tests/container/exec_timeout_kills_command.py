"""
Test for coi container exec - [exec] timeout stops a hung command.

Tests that:
1. Launch a container
2. Run a command that sleeps far past the [exec] timeout
3. Verify coi exits 124 and names the [exec] timeout
4. Verify the command's processes are gone from the container
5. Repeat with a child that ignores SIGTERM under a command that obeys it:
   the in-container escalation SIGKILLs the whole group, so the child dies too
"""

import re
import subprocess
import time

from support.helpers import (
    calculate_container_name,
    exec_in,
    write_trusted_coi_config,
)


def wait_no_sleeps_left(coi_binary, container_name, pattern, marker):
    """Poll until pgrep in the container finds no process matching pattern.

    coi container exec does not pass the command's exit code through - a
    working exec of a failing command exits 1 - so the probe echoes pgrep's
    own status and only that echo counts: rc 1 with no echo is a broken
    exec, not a dead process.
    """
    deadline = time.monotonic() + 30
    while True:
        _, out = exec_in(coi_binary, container_name, f"pgrep -f '{pattern}'; echo {marker}=$?")
        match = re.search(rf"{marker}=(\d+)", out)
        if match and match.group(1) == "1":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the timed-out command survived in the container: {out}")
        time.sleep(1)


def test_exec_timeout_kills_command(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that a command past [exec] timeout is stopped and its tree dies.

    Flow:
    1. Launch a container
    2. Run `sleep 301 & sleep 302` under [exec] timeout = "2s"
    3. Verify coi exits 124 and says the [exec] timeout stopped it
    4. Poll until pgrep finds no sleep of that command left in the container
    5. Run a command that obeys TERM with a child that ignores it, and verify
       the same: the escalation SIGKILLs the group a grace period later
    6. Cleanup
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

    env = write_trusted_coi_config('[exec]\ntimeout = "2s"\n')

    # === Phase 2: the [exec] timeout stops the hung command ===

    start = time.monotonic()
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
    elapsed = time.monotonic() - start

    assert result.returncode == 124, (
        f"the timed-out exec should exit 124, got {result.returncode}. stderr: {result.stderr}"
    )
    # An obedient command must not wait for the kill grace.
    assert elapsed < 2 + 5, (
        f"the timed-out exec took {elapsed:.1f} s, want under the 2s timeout plus the 5s kill grace"
    )
    combined = result.stdout + result.stderr
    assert "[exec] timeout" in combined, f"coi should name the [exec] timeout. output: {combined}"

    # === Phase 3: the command's process tree is gone from the container ===

    # The pattern cannot match this probe's own command line: the regex
    # needs sleep 301 or sleep 302, the probe carries the bracketed form.
    wait_no_sleeps_left(coi_binary, container_name, "sleep 30[12]", "probe_rc")

    # === Phase 4: a child that ignores SIGTERM dies to the escalation ===

    # The command itself dies at the deadline: the wrapper must still wait for
    # the child and SIGKILL the group a grace period later.
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "sh",
            "-c",
            '(trap "" TERM; exec sleep 311) & exec sleep 312',
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )

    assert result.returncode == 124, (
        f"the exec with a TERM-ignoring child should exit 124, got {result.returncode}. stderr: {result.stderr}"
    )

    # === Phase 5: the ignoring child is gone too ===

    wait_no_sleeps_left(coi_binary, container_name, "sleep 31[12]", "probe2_rc")

    # === Phase 6: Cleanup ===

    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
