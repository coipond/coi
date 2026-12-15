"""
Test for tests/conftest.py - the cleanup_containers fixture spares the user's tmux.

Tests that:
1. A test run started from inside a user's tmux does not touch the user's server
2. The run's own tmux server is gone before the next test, pass or fail
3. The run's private tmux directory is removed when the run ends
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parents[1]

NESTED = """
import os
import subprocess

import pytest

RECORD = os.environ["NESTED_RECORD"]


def tmux(*args):
    return subprocess.run(["tmux", *args], capture_output=True, text=True, timeout=10)


def record(name):
    out = tmux("list-sessions", "-F", "#{socket_path} #{session_name}")
    with open(RECORD, "a") as f:
        f.write(f"{name} rc={out.returncode}\\n{out.stdout}\\n")


def test_first(cleanup_containers):
    # Short sleep: if the cleanup under test fails, the server (which exits with
    # its last session) still ends by itself.
    started = tmux("new-session", "-d", "-s", "leftover", "sleep 60")
    assert started.returncode == 0, started.stderr
    record("first")
    assert os.environ["NESTED_FIRST_PASSES"] == "1"


def test_second(cleanup_containers):
    record("second")
"""


def _tmux_env(directory, **extra):
    env = {k: v for k, v in os.environ.items() if k != "TMUX"}
    env["TMUX_TMPDIR"] = str(directory)
    env.update(extra)
    return env


def _write_fake(path, body="exit 0"):
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)


def _sessions(record_text, name):
    """Return the (socket, session) lines recorded for one nested test."""
    block = record_text.split(f"{name} rc=", 1)[1].split("\n\n", 1)[0]
    return [line for line in block.splitlines()[1:] if line.strip()]


@pytest.mark.parametrize("first_passes", [True, False], ids=["first-passes", "first-fails"])
def test_cleanup_keeps_user_tmux_sessions(first_passes, tmp_path):
    """
    Test that the test cleanup spares the user's tmux sessions.

    Flow:
    1. Start a stand-in user tmux server with one session
    2. Run tests/conftest.py as a plugin, from inside that tmux, on two nested
       tests: the first leaves a session behind, the second lists the sessions
       (fake coi, incus and sudo: nothing reaches a real container)
    3. Verify the leftover session lived on a server outside the user's, the
       second test did not see it, the user's server still lists exactly its
       own session, and the run's private directory is gone
    """
    assert shutil.which("tmux"), "tmux is required: the cleanup fixture runs it"

    user_dir = Path(tempfile.mkdtemp(prefix="u-", dir="/tmp"))
    user_env = _tmux_env(user_dir)
    list_user = ["tmux", "list-sessions", "-F", "#{socket_path} #{session_name}"]
    # Short directories straight under /tmp: a unix socket path is limited to
    # about 107 bytes, so not pytest's tmp_path.
    user_socket = str(user_dir / f"tmux-{os.getuid()}" / "default")
    nested_tmp = Path(tempfile.mkdtemp(prefix="n-", dir="/tmp"))
    try:
        started = subprocess.run(
            ["tmux", "new-session", "-d", "-s", "user-session", "sleep 600"],
            env=user_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert started.returncode == 0, started.stderr
        before = subprocess.run(
            list_user, env=user_env, capture_output=True, text=True, timeout=10, check=True
        ).stdout.splitlines()
        assert len(before) == 1 and before[0].endswith(" user-session"), before
        assert before[0].startswith(f"{user_socket} "), before

        fakes = tmp_path / "fakes"
        fakes.mkdir()
        for name in ("coi", "incus", "sudo"):
            _write_fake(fakes / name)
        record = tmp_path / "record.txt"
        (tmp_path / "test_nested.py").write_text(NESTED)
        env = _tmux_env(
            user_dir,
            TMUX=f"{user_socket},{os.getpid()},0",
            TMPDIR=str(nested_tmp),
            PYTHONPATH=str(TESTS_DIR),
            PATH=f"{fakes}{os.pathsep}{os.environ['PATH']}",
            COI_BINARY=str(fakes / "coi"),
            NESTED_RECORD=str(record),
            NESTED_FIRST_PASSES="1" if first_passes else "0",
        )
        run = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-p",
                "conftest",
                "-p",
                "no:randomly",
                "-p",
                "no:cacheprovider",
                "-p",
                "no:rerunfailures",
                "-c",
                "/dev/null",
                "--rootdir",
                str(tmp_path),
                "-q",
                "-o",
                "python_files=test_*.py",
                str(tmp_path / "test_nested.py"),
            ],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=120,
        )
        out = run.stdout + run.stderr

        expected = "2 passed" if first_passes else "1 failed, 1 passed"
        assert expected in out, out
        text = record.read_text()
        first = _sessions(text, "first")
        assert any(line.endswith(" leftover") for line in first), text
        assert all(not line.startswith(str(user_dir)) for line in first), text
        assert not any(line.endswith(" leftover") for line in _sessions(text, "second")), text

        after = subprocess.run(
            list_user, env=user_env, capture_output=True, text=True, timeout=10
        ).stdout.splitlines()
        assert after == before, f"user's sessions changed: {before} -> {after}"
        assert not list(nested_tmp.glob("coi-tmux-*")), "the run's tmux directory was not removed"
    finally:
        sockets = [user_socket, *map(str, nested_tmp.glob("coi-tmux-*/tmux-*/default"))]
        for socket in sockets:
            subprocess.run(["tmux", "-S", socket, "kill-server"], capture_output=True, timeout=10)
        shutil.rmtree(user_dir, ignore_errors=True)
        shutil.rmtree(nested_tmp, ignore_errors=True)
