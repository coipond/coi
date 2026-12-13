"""
Test for scripts/check-e2e-argv.py - the run-past-parsing timeout.

Tests that:
1. A command that outlives RUN_TIMEOUT_SEC reports no mismatch
2. Its forked child dies with the process group
"""

import os
import time

import pytest


def test_timeout_kills_group(e2e_argv, argv_sandbox, tmp_path, monkeypatch):
    """
    Test the timeout path with a fake coi that sleeps and forks a sleeper.

    Flow:
    1. Monkeypatch RUN_TIMEOUT_SEC to 1 and run the fake coi
    2. Verify no mismatch is reported
    3. Verify the forked child is gone within 5 s
    """
    monkeypatch.setattr(e2e_argv, "RUN_TIMEOUT_SEC", 1)
    pidfile = tmp_path / "child.pid"
    fake = tmp_path / "fake-coi"
    fake.write_text(
        f"#!/bin/sh\nsleep 120 </dev/null >/dev/null 2>&1 &\necho $! > {pidfile}\nsleep 3\n"
    )
    fake.chmod(0o755)
    env, cwd = argv_sandbox

    assert e2e_argv.parse_mismatch(str(fake), ["x"], env, cwd) is None

    pid = int(pidfile.read_text())
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.1)
    pytest.fail("the forked child survived the timeout kill")
