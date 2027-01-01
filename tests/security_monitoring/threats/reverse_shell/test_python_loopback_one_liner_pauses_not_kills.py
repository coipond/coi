"""Test that a loopback-only Python one-liner pauses the container instead of
killing it."""

import subprocess

import pytest

from support.monitoring import (
    cleanup_container,
    container_absent,
    get_container_state,
    get_threat_events,
    inject_faked_process,
    start_shell,
    wait_for_container_running,
    wait_for_frozen,
)

# A Python one-liner that names a socket and shows only a loopback address: the
# port probe an agent runs against its own dev server. It spells the socket with
# create_connection rather than socket.socket, because the exec watcher reports
# that keyword on its own and this test is about the process scan.
LOOPBACK_PROBE = "python3 -c import socket; socket.create_connection(('127.0.0.1', 8000))"

# What a shell puts in place of one single quote inside a single-quoted word.
SPLICE = "'\"'\"'"

# The wrapper an agent runs its commands through. It re-quotes the command it
# evals, so the address reaches the monitor behind a splice, and the wrapper is a
# process of its own in the same poll: it has to read as loopback too, or pausing
# the probe alone would not keep the container up.
AGENT_WRAPPER = (
    "bash -c source /tmp/snap.sh 2>/dev/null || true && eval "
    "'python3 -c \"import socket; socket.create_connection(("
    + SPLICE
    + "127.0.0.1"
    + SPLICE
    + ", 8000))\"' < /dev/null && pwd -P >| /tmp/cwd"
)

# Both live 12s: long enough for the monitor to catch them, short enough that
# they are gone before the responder would alert for them again — a paused
# process does not count down while paused, so they end soon after the container
# runs again.
PROBE_SECONDS = 12


def test_python_loopback_one_liner_pauses_not_kills(test_workspace, enable_monitoring, coi_binary):
    """A loopback-only `python -c` is HIGH: the container is paused, never
    killed, and `coi unfreeze` brings it back."""
    container_name, proc = start_shell(test_workspace, coi_binary, 81)
    try:
        inject_faked_process(container_name, AGENT_WRAPPER, seconds=PROBE_SECONDS)
        inject_faked_process(container_name, LOOPBACK_PROBE, seconds=PROBE_SECONDS)

        if not wait_for_frozen(container_name):
            pytest.fail(
                "Container should be auto-paused on the loopback Python one-liner "
                f"(state: {get_container_state(container_name)!r}, "
                f"events: {get_threat_events(container_name)!r})"
            )

        events = get_threat_events(container_name)
        high = [e for e in events if e.get("level") == "high"]
        rs_high = [e for e in high if "reverse shell" in (e.get("description") or "").lower()]
        assert rs_high, f"Expected a HIGH reverse-shell threat for the one-liner, got {events!r}"
        # The wrapper counts as much as the command inside it: reading the
        # address through its quoting is what keeps this a pause, not a kill.
        assert any(
            "bash -c source /tmp/snap.sh" in (e.get("description") or "") for e in rs_high
        ), f"Expected the agent's shell wrapper among the HIGH threats, got {rs_high!r}"
        critical = [e for e in events if e.get("level") == "critical"]
        assert not critical, f"A loopback one-liner must not raise CRITICAL, got {critical!r}"
        assert not container_absent(container_name), (
            "A loopback one-liner must not kill the container"
        )
        assert [e for e in rs_high if e.get("action") == "paused"], (
            f"Expected a HIGH reverse-shell threat to be the one that paused the container, "
            f"got {rs_high!r}"
        )

        result = subprocess.run(
            [coi_binary, "unfreeze", container_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"coi unfreeze failed:\n{result.stdout}\n{result.stderr}"
        assert wait_for_container_running(container_name), (
            "Container should be Running again after coi unfreeze "
            f"(state: {get_container_state(container_name)!r})"
        )
    finally:
        proc.terminate()
        cleanup_container(container_name, coi_binary)
