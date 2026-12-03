"""Test large write detection for data exfiltration prevention."""

import subprocess
import time

import pytest

from support.monitoring import (
    cleanup_container,
    container_io_stat,
    get_container_name_from_workspace,
    get_container_state,
    get_threat_events,
    wait_for_container_running,
    wait_for_reads_to_settle,
)


def test_large_write_triggers_high_threat(
    test_workspace, enable_monitoring_low_thresholds, coi_binary
):
    """Test that large writes (potential data exfiltration) trigger HIGH threat."""
    proc = subprocess.Popen(
        [
            coi_binary,
            "shell",
            "--workspace",
            test_workspace,
            "--slot",
            "42",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    container_name = get_container_name_from_workspace(test_workspace).rsplit("-", 1)[0] + "-42"

    if not wait_for_container_running(container_name):
        proc.terminate()
        pytest.fail(f"Container {container_name} did not start")

    # Let startup I/O finish before the write under test. The tool loading at
    # startup (Claude Code reads its ~400 MB binary) is above the 50 MB read
    # threshold: when that read lands after the monitor's first sample, it
    # raises a HIGH read threat and freezes the container, and the write below
    # would then never reach the disk. That read threat is not what this test
    # measures, so unfreeze and let the reads settle again; a later HIGH
    # threat is still recorded in the audit log ("logged (already paused)").
    wait_for_reads_to_settle(container_name)
    if get_container_state(container_name) == "Frozen":
        subprocess.run([coi_binary, "unfreeze", container_name], check=True, timeout=30)
        if not wait_for_container_running(container_name):
            proc.terminate()
            pytest.fail(f"Container {container_name} did not resume after unfreeze")
        wait_for_reads_to_settle(container_name, min_wait=2)

    # Write a large file (200MB) - potential data exfiltration
    # Use bs=50M count=4 so writes clearly exceed the 50MB threshold
    # in a single poll interval. Avoid oflag=direct as it can fail
    # silently in some container configurations.
    # Note: The dd command may timeout or be interrupted if monitoring pauses/kills container
    try:
        subprocess.Popen(
            [
                "incus",
                "exec",
                container_name,
                "--",
                "dd",
                "if=/dev/zero",
                "of=/workspace/exfiltration_test.bin",
                "bs=50M",
                "count=4",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass  # Expected if monitoring pauses/stops the container

    # Give dd a moment to start writing before polling
    time.sleep(2)

    # Poll for HIGH threat event or Frozen state instead of blind sleep
    write_threat_found = False
    for _ in range(30):
        time.sleep(1)
        events = get_threat_events(container_name)
        write_threats = [
            e
            for e in events
            if e.get("level") == "high"
            and e.get("category") == "filesystem"
            and "write" in e.get("title", "").lower()
        ]
        if len(write_threats) > 0:
            write_threat_found = True
            break
        # Container may be paused/frozen on HIGH threat
        state = get_container_state(container_name)
        if state == "Frozen":
            # Give one more second for audit log flush
            time.sleep(1)
            events = get_threat_events(container_name)
            write_threats = [
                e
                for e in events
                if e.get("level") == "high"
                and e.get("category") == "filesystem"
                and "write" in e.get("title", "").lower()
            ]
            if len(write_threats) > 0:
                write_threat_found = True
            break

    proc.terminate()

    if not write_threat_found:
        events = get_threat_events(container_name)
        print("\n=== Large Write Test Debug ===")
        print(f"Container state: {get_container_state(container_name)}")
        print(f"Total events: {len(events)}")
        for event in events:
            print(
                f"- level={event.get('level')}, category={event.get('category')}, "
                f"title={event.get('title')}"
            )
        print("=== End Debug ===\n")

    assert write_threat_found, (
        f"Expected HIGH threat for 200MB write, got {len(write_threats)} write threats. "
        "Large writes should be detected as potential data exfiltration."
        + container_io_stat(container_name)
    )

    cleanup_container(container_name, coi_binary)
