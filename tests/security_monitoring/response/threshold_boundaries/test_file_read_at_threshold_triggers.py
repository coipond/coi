"""Test detector behavior at threshold boundaries."""

import subprocess
from pathlib import Path

import pytest

from support.monitoring import (
    cleanup_container,
    container_io_stat,
    direct_read_output,
    get_container_name_from_workspace,
    get_threat_events,
    io_snapshots,
    no_startup_io_threat,
    start_direct_read,
    wait_for_container_running,
    wait_for_frozen,
    wait_for_io_detection,
    wait_for_reads_to_settle,
)


def test_file_read_at_threshold_triggers(
    test_workspace, enable_monitoring_low_thresholds, coi_binary
):
    """Test that reading above 50MB threshold triggers HIGH threat."""
    # Create 120MB file (above 50MB threshold). A read of S MB at v MB/s puts
    # at least min(S/2, v*T) MB into one poll of T s (a poll boundary can
    # split the read at worst in half), so with the fixture's 2 s polls 120 MB
    # exceeds 50 MB in one poll at any disk speed over 25 MB/s (CI:
    # 56.8-174 MB/s). A 75 MB file can split into polls that each stay below
    # the threshold, while 120 MB is still a "near threshold" test (vs the
    # 250 MB "well above threshold" test).
    large_file = Path(test_workspace) / "data120mb.bin"
    large_file.write_bytes(b"B" * (120 * 1024 * 1024))

    # Capture stderr for debugging
    stderr_file = Path("/tmp") / "coi-test-120mb-debug.log"
    stderr_fd = open(stderr_file, "w")  # noqa: SIM115

    proc = subprocess.Popen(
        [
            coi_binary,
            "shell",
            "--workspace",
            test_workspace,
            "--slot",
            "28",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=stderr_fd,
    )

    container_name = get_container_name_from_workspace(test_workspace).rsplit("-", 1)[0] + "-28"

    if not wait_for_container_running(container_name):
        proc.terminate()
        stderr_fd.close()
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

    # Read the 120MB file using dd with direct I/O to bypass cache
    dd_proc = start_direct_read(container_name, "/workspace/data120mb.bin")

    paused = wait_for_frozen(container_name)

    # Close stderr and print debug log BEFORE assertions
    proc.terminate()
    stderr_fd.close()

    print("\n=== Coi 120MB Read Debug Log ===")
    if stderr_file.exists():
        print(stderr_file.read_text())
    print("=== End Debug Log ===\n")

    assert paused, (
        "Container should be paused on 120MB read (above threshold)"
        + container_io_stat(container_name, test_workspace)
        + direct_read_output(dd_proc)
        + io_snapshots(container_name)
    )

    # Verify HIGH threat logged
    events = get_threat_events(container_name)
    high_fs = [e for e in events if e.get("level") == "high" and e.get("category") == "filesystem"]
    assert len(high_fs) > 0, "120MB read should trigger HIGH filesystem threat"

    cleanup_container(container_name, coi_binary)
