"""Test that legitimate commands don't trigger false alerts."""

import re
import subprocess
import time

import pytest

from support.helpers import exec_in
from support.monitoring import (
    cleanup_container,
    container_failure_context,
    get_container_name_from_workspace,
    get_container_state,
    get_threat_events,
    wait_for_container_running,
)


def test_legitimate_nc_usage_no_alert(test_workspace, enable_monitoring, coi_binary):
    """Test that nc without -e flag doesn't trigger false alert. The nc check's
    echoed exit code proves it ran before the not-flagged asserts."""
    proc = subprocess.Popen(
        [
            coi_binary,
            "shell",
            "--workspace",
            test_workspace,
            "--slot",
            "24",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    container_name = get_container_name_from_workspace(test_workspace).rsplit("-", 1)[0] + "-24"

    try:
        if not wait_for_container_running(container_name):
            pytest.fail(f"Container {container_name} did not start")

        # Wait for monitoring baseline to stabilize
        time.sleep(10)

        # Use nc for legitimate port listening (no -e, no network connection)
        # Just check if nc exists, don't actually listen. nc may be absent
        # from the image: `which` exits 1 then. The echoed code, not coi's,
        # proves `which` ran: the incus client exits 1 for its own failures
        # up to 7.7 (7.8: 255) and coi passes it through.
        rc, out = exec_in(coi_binary, container_name, "which nc; echo which_rc=$?", timeout=30)
        match = re.search(r"which_rc=(\d+)", out)
        if not (rc == 0 and match and int(match.group(1)) in (0, 1)):
            pytest.fail(
                f"nc check did not run (rc={rc}): {out}\n"
                + container_failure_context(container_name)
            )

        time.sleep(5)

        # Container should still be running
        state = get_container_state(container_name)
        assert state == "Running", (
            f"Container should stay running on legitimate nc check, got {state}"
        )

        # No CRITICAL threats should be logged for simple nc check
        events = get_threat_events(container_name)
        critical = [e for e in events if e.get("level") == "critical"]

        # If any critical events, they shouldn't be about nc without -e
        for event in critical:
            desc = event.get("description", "").lower()
            # Should not flag nc without suspicious patterns
            assert "nc" not in desc or "-e" in desc or "tcp" in desc, (
                f"nc without -e or network shouldn't trigger: {desc}"
            )
    finally:
        proc.terminate()
        cleanup_container(container_name, coi_binary)
