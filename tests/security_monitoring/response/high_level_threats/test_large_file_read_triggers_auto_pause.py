"""Test HIGH-level threats that trigger auto-pause."""

import subprocess
from pathlib import Path

import pytest

from support.monitoring import (
    cleanup_container,
    container_io_stat,
    direct_read_output,
    get_container_name_from_workspace,
    get_container_state,
    get_threat_events,
    io_snapshots,
    no_startup_io_threat,
    start_direct_read,
    wait_for_container_running,
    wait_for_frozen,
    wait_for_io_detection,
    wait_for_reads_to_settle,
)


def test_large_file_read_triggers_auto_pause(
    test_workspace, enable_monitoring_low_thresholds, coi_binary
):
    """Test large file read detection (HIGH) triggers auto-pause."""
    # Create a 200MB binary file (well above the 50MB threshold).
    # Using a binary file with write_bytes and direct dd (same pattern as the
    # reliably passing test_file_read_above_threshold_triggers) to ensure
    # O_DIRECT succeeds and block I/O is counted by the cgroup monitor.
    large_file = Path(test_workspace) / "secrets.bin"
    large_file.write_bytes(b"S" * (200 * 1024 * 1024))

    proc = subprocess.Popen(
        [coi_binary, "shell", "--workspace", str(test_workspace), "--slot", "6"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    container_name = get_container_name_from_workspace(str(test_workspace)).rsplit("-", 1)[0] + "-6"

    if not wait_for_container_running(container_name):
        proc.terminate()
        pytest.fail(f"Container {container_name} did not start")

    assert wait_for_io_detection(container_name, 50), (
        "Monitor I/O detection did not go live before the read (no quiet poll after the baseline)"
        + io_snapshots(container_name)
    )
    wait_for_reads_to_settle(container_name)
    assert no_startup_io_threat(container_name), (
        "Start-up I/O froze the container or raised a HIGH threat before the read"
        + io_snapshots(container_name)
    )

    # Read the 200MB file directly with dd and O_DIRECT to bypass page cache.
    # Running dd directly (not via a python wrapper) matches the reliable pattern
    # used in test_file_read_above_threshold_triggers which consistently passes.
    dd_proc = start_direct_read(container_name, "/workspace/secrets.bin")

    paused = wait_for_frozen(container_name)

    if not paused:
        events = get_threat_events(container_name)
        print("\n=== DEBUG: large file read test - container not paused ===")
        print(f"Final state: {get_container_state(container_name)}")
        print(f"Total threat events: {len(events)}")
        for event in events:
            print(
                f"- level={event.get('level')}, category={event.get('category')}, "
                f"action={event.get('action')}, desc={event.get('description')[:80] if event.get('description') else 'N/A'}"
            )
        print("=== END DEBUG ===\n")

    proc.terminate()

    assert paused, (
        "Container should be auto-paused on HIGH threat (large file read)"
        + container_io_stat(container_name, test_workspace)
        + direct_read_output(dd_proc)
        + io_snapshots(container_name)
    )

    # Verify HIGH threat in audit log
    events = get_threat_events(container_name)
    high_threats = [e for e in events if e.get("level") == "high"]
    assert len(high_threats) > 0, "Expected HIGH threat event for large file read"

    # Verify action was "paused"
    paused_events = [e for e in events if e.get("action") == "paused"]
    assert len(paused_events) > 0, "Expected action='paused' in audit log"

    cleanup_container(container_name, coi_binary)
