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
    wait_for_threats,
)

# What a shell puts in place of one single quote inside a single-quoted word.
SPLICE = "'\"'\"'"

# How long the two processes below live. A paused process does not count down
# while it is paused, so both are gone soon after the container runs again and
# before the responder would alert for either of them a second time.
LIFETIME = 12

# What the audit log says about the wrapper: the command line it matched is the
# description's own words, so this is how the test picks it out of the events.
WRAPPER_HINT = "bash -c source /tmp/snap.sh"

# The port probe an agent runs against its own dev server. It spells the socket
# with create_connection rather than socket.socket, because the exec watcher
# reports that keyword on its own and this test is about the process scan.
LOOPBACK_PROBE = "python3 -c import socket; socket.create_connection(('127.0.0.1', 8000))"

# The wrapper an agent runs its commands through, as its own command line reads:
# shell code that carries a quoted empty string, then the command re-quoted for
# the eval. The sleep keeps the wrapper alive for a poll or two whether or not
# the probe connects — nothing listens on that port in a fresh container — and
# the `true` after it is not decoration: bash runs the last command of `-c` with
# `exec`, so a sleep that is last replaces the wrapper process, and the command
# line the monitor has to read is gone before it looks.
AGENT_WRAPPER = (
    "source /tmp/snap.sh 2>/dev/null || true; "
    'case "$__cc_lib_rest" in ' + SPLICE + SPLICE + ") break;; esac; "
    "eval 'python3 -c \"import socket, time; socket.create_connection(("
    + SPLICE
    + "127.0.0.1"
    + SPLICE
    + f", 8000)); time.sleep({LIFETIME})\"' < /dev/null && pwd -P >| /tmp/cwd"
    + f"; sleep {LIFETIME}; true"
)


def wrapper_high(event):
    """The HIGH reverse-shell event for the agent's shell wrapper: the wrapper is
    a process of its own, so it is reported on its own command line."""
    text = (event.get("description") or "").lower()
    return event.get("level") == "high" and "reverse shell" in text and WRAPPER_HINT in text


def test_python_loopback_one_liner_pauses_not_kills(test_workspace, enable_monitoring, coi_binary):
    """A loopback-only `python -c` is HIGH: the container is paused, never
    killed, and `coi unfreeze` brings it back."""
    container_name, proc = start_shell(test_workspace, coi_binary, 81)
    try:
        # A real wrapper: the collector records its argv as `bash`, `-c`, and the
        # payload as one word, which is the shape the scan has to read.
        subprocess.Popen(
            ["incus", "exec", container_name, "--", "bash", "-c", AGENT_WRAPPER],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # The probe again as a renamed process, which is how a one-liner that
        # already ran still shows in the poll.
        inject_faked_process(container_name, LOOPBACK_PROBE, seconds=LIFETIME)

        if not wait_for_frozen(container_name):
            pytest.fail(
                "Container should be auto-paused on the loopback Python one-liner "
                f"(state: {get_container_state(container_name)!r}, "
                f"events: {get_threat_events(container_name)!r})"
            )

        # The wrapper counts as much as the command inside it: reading the
        # address through its quoting is what keeps this a pause, not a kill.
        # Its event can land a poll after the one that froze the container — the
        # probe may be handled first, and freezing does not stop the scan — so
        # wait for it instead of reading the log once, and only then read the
        # whole log for what must not be in it.
        assert wait_for_threats(container_name, wrapper_high), (
            "Expected the agent's shell wrapper among the HIGH reverse-shell threats, got "
            f"{get_threat_events(container_name)!r}"
        )

        events = get_threat_events(container_name)
        rs_high = [
            e
            for e in events
            if e.get("level") == "high" and "reverse shell" in (e.get("description") or "").lower()
        ]
        assert rs_high, f"Expected a HIGH reverse-shell threat for the one-liner, got {events!r}"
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
