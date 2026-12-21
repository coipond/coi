"""Test large write detection for data exfiltration prevention."""

import subprocess

import pytest

from support.monitoring import (
    cleanup_container,
    container_io_stat,
    get_container_name_from_workspace,
    get_container_state,
    get_threat_events,
    io_snapshots,
    wait_for_container_running,
    wait_for_frozen,
    wait_for_io_detection,
    wait_for_reads_to_settle,
    wait_for_threats,
)


def _is_write_threat(event):
    return (
        event.get("level") == "high"
        and event.get("category") == "filesystem"
        and "write" in event.get("title", "").lower()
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

    assert wait_for_io_detection(container_name, 50), (
        "Monitor I/O detection did not go live before the write (no quiet poll after the baseline)"
        + io_snapshots(container_name)
    )
    # Let startup I/O finish before the write under test. A start-up longer
    # than the monitor's start-up window can still raise a HIGH read threat
    # and freeze the container before the write below reaches the disk. That
    # read threat is not what this test measures, so unfreeze and let the
    # reads settle again; the write threat then pauses it again.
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

    # A HIGH threat auto-pauses the container, so a frozen container can
    # write no more: wait for it (also covers dd starting), then for the
    # audit log flush.
    wait_for_frozen(container_name, max_wait=32)
    write_threats = wait_for_threats(container_name, _is_write_threat, max_wait=2)
    write_threat_found = bool(write_threats)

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
        + io_snapshots(container_name)
    )

    cleanup_container(container_name, coi_binary)
