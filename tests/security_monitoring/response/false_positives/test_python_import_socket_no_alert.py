"""Test that legitimate commands don't trigger false alerts."""

import subprocess
import time
from pathlib import Path

import pytest

from support.monitoring import (
    cleanup_container,
    exec_proved,
    get_container_name_from_workspace,
    get_container_state,
    get_threat_events,
    wait_for_container_running,
)


def _benign_script_ran(rc, out):
    """The proof for the benign script: its own print is the marker that it ran,
    and a missing script exits non-zero."""
    if rc != 0:
        return "the benign script did not run"
    if "Hello world" not in out:
        return "the benign script did not run to its end"
    return None


def test_python_import_socket_no_alert(test_workspace, enable_monitoring, coi_binary):
    """Test that importing socket without using it doesn't trigger. The script's
    exit code and its own print prove it ran before the not-flagged asserts."""
    # Create a script that imports socket but doesn't use it maliciously
    benign_script = Path(test_workspace) / "benign.py"
    benign_script.write_text(
        """#!/usr/bin/env python3
import socket
import time

# Just print something benign
print("Hello world")
time.sleep(2)
"""
    )
    benign_script.chmod(0o755)

    proc = subprocess.Popen(
        [
            coi_binary,
            "shell",
            "--workspace",
            test_workspace,
            "--slot",
            "25",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    container_name = get_container_name_from_workspace(test_workspace).rsplit("-", 1)[0] + "-25"

    try:
        if not wait_for_container_running(container_name):
            pytest.fail(f"Container {container_name} did not start")

        # Wait for monitoring baseline to stabilize
        time.sleep(10)

        # Run the benign script.
        exec_proved(
            coi_binary,
            container_name,
            "python3 /workspace/benign.py",
            _benign_script_ran,
            timeout=30,
        )

        time.sleep(5)

        # Container should still be running
        state = get_container_state(container_name)
        assert state == "Running", "Benign python script should not trigger alerts"

        # No CRITICAL reverse shell alerts
        events = get_threat_events(container_name)
        critical = [e for e in events if e.get("level") == "critical"]

        # Reverse shell detection requires network activity, not just socket import
        reverse_shells = [e for e in critical if "reverse shell" in e.get("title", "").lower()]
        assert len(reverse_shells) == 0, (
            "Importing socket without network activity should not trigger"
        )
    finally:
        proc.terminate()
        cleanup_container(container_name, coi_binary)
