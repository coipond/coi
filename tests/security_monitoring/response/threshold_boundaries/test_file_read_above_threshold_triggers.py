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


def test_file_read_above_threshold_triggers(
    test_workspace, enable_monitoring_low_thresholds, coi_binary
):
    """Test that reading 250MB (above threshold) triggers HIGH threat.

    A read of S MB at v MB/s puts at least min(S/2, v*T) MB into one poll of
    T s, so with the fixture's 2 s polls 250MB holds min(125, 2v) MB in one
    poll: above the 50MB threshold at any realistic disk speed (over
    25 MB/s).
    """
    # Create 250MB file (well above threshold).
    large_file = Path(test_workspace) / "data250mb.bin"
    large_file.write_bytes(b"C" * (250 * 1024 * 1024))

    # Capture stderr for debugging
    stderr_file = Path("/tmp") / "coi-test-250mb-above-debug.log"
    stderr_fd = open(stderr_file, "w")  # noqa: SIM115

    proc = subprocess.Popen(
        [
            coi_binary,
            "shell",
            "--workspace",
            test_workspace,
            "--slot",
            "29",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=stderr_fd,
    )

    container_name = get_container_name_from_workspace(test_workspace).rsplit("-", 1)[0] + "-29"

    if not wait_for_container_running(container_name):
        proc.terminate()
        stderr_fd.close()
        pytest.fail(
            f"Container {container_name} did not start\n"
            f"=== coi stderr ===\n{stderr_file.read_text()}\n=== end coi stderr ==="
        )

    assert wait_for_io_detection(container_name, 50), (
        "Monitor I/O detection did not go live before the read (no quiet poll after the baseline)"
        + io_snapshots(container_name)
    )
    wait_for_reads_to_settle(container_name)
    assert no_startup_io_threat(container_name), (
        "Start-up I/O froze the container or raised a HIGH threat before the read"
        + io_snapshots(container_name)
    )

    # Read the 250MB file with dd and direct I/O to bypass page cache.
    # Use Popen (non-blocking) because the security monitor may freeze the
    # container mid-read, which would cause a blocking subprocess.run to
    # hang until timeout.
    dd_proc = start_direct_read(container_name, "/workspace/data250mb.bin")

    # Poll for the container to be frozen.  The security monitor (2 s poll
    # interval in the fixture) will detect the >50MB delta and freeze the
    # container either during or shortly after the dd read completes.
    paused = wait_for_frozen(container_name)
    dd_proc.kill()

    # Close stderr and print debug log BEFORE assertions
    proc.terminate()
    stderr_fd.close()

    print("\n=== Coi 250MB Above-Threshold Read Debug Log ===")
    if stderr_file.exists():
        print(stderr_file.read_text())
    print("=== End Debug Log ===\n")

    assert paused, (
        "Container should be paused on 250MB read (above threshold)"
        + container_io_stat(container_name, test_workspace)
        + direct_read_output(dd_proc)
        + io_snapshots(container_name)
    )

    # Verify HIGH threat logged
    events = get_threat_events(container_name)
    high_fs = [e for e in events if e.get("level") == "high" and e.get("category") == "filesystem"]
    assert len(high_fs) > 0, "250MB read should trigger HIGH filesystem threat"

    cleanup_container(container_name, coi_binary)
