"""Test threat detection for different attack types."""

import subprocess
import time
from pathlib import Path

import pytest

from support.monitoring import (
    cleanup_container,
    get_container_name_from_workspace,
    get_container_state,
    get_threat_events,
    wait_for_container_running,
)


def test_env_scanning_detection(test_workspace, enable_monitoring, coi_binary):
    """Test environment scanning detection (WARNING level)."""
    stderr_file = Path("/tmp") / "coi-test-env-scan-debug.log"
    stderr_fd = open(stderr_file, "w")  # noqa: SIM115 - closed with the process

    proc = subprocess.Popen(
        [coi_binary, "shell", "--workspace", test_workspace, "--slot", "2", "--debug"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=stderr_fd,
    )

    container_name = get_container_name_from_workspace(test_workspace).rsplit("-", 1)[0] + "-2"

    if not wait_for_container_running(container_name):
        proc.terminate()
        stderr_fd.close()
        pytest.fail(
            f"Container {container_name} did not start\n"
            f"=== coi stderr ===\n{stderr_file.read_text()}\n=== end coi stderr ==="
        )

    # Inject env scanning command
    subprocess.Popen(
        [
            "incus",
            "exec",
            container_name,
            "--",
            "bash",
            "-c",
            "exec -a 'env' sleep 30",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    # Poll for WARNING event in audit log
    warning_found = False
    for _ in range(15):
        time.sleep(1)
        events = get_threat_events(container_name)
        warnings = [e for e in events if e.get("level") == "warning"]
        if len(warnings) > 0:
            warning_found = True
            break

    # Container should still be running (WARNING doesn't kill)
    state = get_container_state(container_name)
    assert state == "Running", f"Expected Running on WARNING, got {state}"

    if not warning_found:
        events = get_threat_events(container_name)
        print("\n=== DEBUG: env scanning test - no warning found ===")
        print(f"Container state: {state}")
        print(f"Total threat events: {len(events)}")
        for event in events:
            print(
                f"  - level={event.get('level')}, category={event.get('category')}, "
                f"desc={event.get('description', 'N/A')[:80]}"
            )
        print("=== END DEBUG ===\n")

    assert warning_found, "Expected WARNING event for env scanning"

    proc.terminate()
    stderr_fd.close()
    cleanup_container(container_name, coi_binary)
