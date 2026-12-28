"""
Test for coi shell --resume - [tool] memory = "fresh" after a crash in a
saved and resumed session: the container holds memory newer than the saved
copy, so the resume keeps it instead of restoring the older copy.

Tests that, for claude and codex (the dummy stands in for the tool's launch,
coi still handles the tool's real config dir):
1. --resume of the saved session restores its memory as before
2. after the resumed coi dies without saving, the next --resume keeps the
   memory written since the last save and prints the newer-memory warning,
   instead of restoring the older saved copy

Flow:
  1. memory = "fresh", persistent; start, plant memory, power off (saved)
  2. --resume=<session 1>: memory restored; append a newer turn; kill coi
     (no save); stop the container
  3. --resume=<session 1> again: the newer memory is kept, warning printed
"""

import json
import math
import re
import signal
import subprocess
from datetime import datetime

import pytest

from support.helpers import (
    calculate_container_name,
    container_cat,
    exec_in,
    exit_tool_to_bash,
    leave_session,
    spawn_coi,
    wait_for,
    wait_for_container_ready,
    wait_for_container_stopped,
    wait_for_prompt,
    write_trusted_coi_config,
)

OLD = "old"
NEW = "new"
WARNING = "The container holds memory newer than the saved copy of session"

TOOLS = {
    "claude": {
        "seed": {".claude/.credentials.json": '{"marker": "newer-memory"}'},
        "memory": "/home/code/.claude/history.jsonl",
    },
    "codex": {
        "seed": {".codex/auth.json": '{"tokens": {"access_token": "newer-memory"}}'},
        "memory": "/home/code/.codex/history.jsonl",
    },
}


def _text(child):
    """Everything the spawned coi has printed, ANSI stripped and unwrapped:
    the pty breaks long lines, so collapse whitespace before searching."""
    raw = child.logfile_read.get_raw_output()
    return " ".join(re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", raw).split())


SAVED_AT = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$")


def _saved_at(metadata):
    """Return the session's saved_at as a host timestamp."""
    match = SAVED_AT.match(metadata["saved_at"])
    if not match:
        raise ValueError(f"unparsable saved_at: {metadata['saved_at']!r}")
    # time.Parse in Go keeps microseconds; a longer fraction is cut to it.
    fraction = (match.group(2) or "")[:7]
    stamp = match.group(1) + fraction + match.group(3)
    fmt = "%Y-%m-%dT%H:%M:%S%z" if not fraction else "%Y-%m-%dT%H:%M:%S.%f%z"
    return datetime.strptime(stamp, fmt).timestamp()


def _read_saved_at(session_dir):
    """Return the session's saved_at, or None while it cannot be read."""
    try:
        with open(session_dir / "metadata.json", encoding="utf-8") as f:
            return _saved_at(json.load(f))
    except (OSError, ValueError, KeyError):
        return None


def _wait_saved_at(session_dir, timeout=30):
    """Wait until the session's metadata holds a readable saved_at; return it."""
    stamp = []

    def readable():
        stamp.clear()
        value = _read_saved_at(session_dir)
        if value is None:
            return False
        stamp.append(value)
        return True

    if not wait_for(readable, timeout=timeout):
        raise ValueError(f"no readable saved_at in {session_dir} within {timeout}s")
    return stamp[0]


def _start(coi_binary, workspace_dir, env, *args):
    child = spawn_coi(coi_binary, ["shell", *args], cwd=workspace_dir, env=env, timeout=120)
    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)
    return child


@pytest.mark.parametrize("tool_name", sorted(TOOLS))
def test_resume_fresh_memory_newer_than_save(
    coi_binary, cleanup_containers, workspace_dir, tmp_path, tool_name
):
    spec = TOOLS[tool_name]
    container = calculate_container_name(workspace_dir, 1)
    memory = spec["memory"]

    fake_home = tmp_path / "fake_home"
    for rel, content in spec["seed"].items():
        path = fake_home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    env = write_trusted_coi_config(
        f'[tool]\nname = "{tool_name}"\nmemory = "fresh"\n[container]\npersistent = true\n'
    )
    env["HOME"] = str(fake_home)
    env["COI_USE_DUMMY"] = "1"
    sessions_dir = fake_home / ".coi" / f"sessions-{tool_name}"
    config_dir = f".{tool_name}"

    try:
        # === Phase 1: save a session that holds planted memory ===
        child = _start(coi_binary, workspace_dir, env)
        rc, out = exec_in(
            coi_binary,
            container,
            f"mkdir -p $(dirname {memory}) && echo {OLD} > {memory}",
            user=1000,
        )
        assert rc == 0, f"planting memory failed: {out}"
        assert exit_tool_to_bash(child), "the tool did not exit to bash"
        leave_session(child, "sudo poweroff", require_exit=True)
        stopped, last = wait_for_container_stopped(coi_binary, container)
        assert stopped, f"{container} still running after poweroff: {last.stdout}{last.stderr}"

        sessions = []

        def saved():
            sessions.clear()
            if sessions_dir.is_dir():
                sessions.extend(p.name for p in sessions_dir.iterdir() if (p / config_dir).is_dir())
            return bool(sessions)

        wait_for(saved, timeout=30)
        assert len(sessions) == 1, f"expected one saved session, got: {sessions}"
        first_session = sessions[0]

        # === Phase 2: resume, a newer turn, then coi dies without saving ===
        child = _start(coi_binary, workspace_dir, env, f"--resume={first_session}")
        assert WARNING not in _text(child), (
            "the first resume restores the saved copy and must not warn"
        )
        ok, content = container_cat(coi_binary, container, memory, user=1000)
        assert ok and content.strip() == OLD, (
            f"--resume should have restored the saved memory: {content!r}"
        )
        # The resume rewrites saved_at at its start, after its restore pushed.
        # coi weighs the container's memory against saved_at rounded up to the
        # next whole second: write the newer turn and rewrite it until the
        # container's own clock puts it past that threshold.
        threshold = math.ceil(_wait_saved_at(sessions_dir / first_session))

        def newer_turn():
            rc, _ = exec_in(coi_binary, container, f"echo {NEW} >> {memory}", user=1000)
            if rc != 0:
                return False
            rc, out = exec_in(coi_binary, container, f"stat -c %Y {memory}", user=1000)
            return rc == 0 and int(out.strip()) > threshold

        assert wait_for(newer_turn, timeout=30), (
            f"the newer turn never landed after saved_at+{threshold}"
        )
        child.kill(signal.SIGKILL)  # coi dies: no save of the newer memory
        child.close()
        subprocess.run(
            [coi_binary, "container", "stop", container], capture_output=True, timeout=60
        )
        stopped, last = wait_for_container_stopped(coi_binary, container)
        assert stopped, f"{container} still running after stop: {last.stdout}{last.stderr}"

        # === Phase 3: --resume keeps the newer memory and says so ===
        child = _start(coi_binary, workspace_dir, env, f"--resume={first_session}")
        warned = WARNING in _text(child)
        ok, content = container_cat(coi_binary, container, memory, user=1000)
        assert exit_tool_to_bash(child), "the tool did not exit to bash"
        leave_session(child, "sudo poweroff", require_exit=True)

        assert NEW in content, (
            f"--resume must keep the memory written after the last save: {content!r}"
        )
        assert warned, f"want the newer-memory warning in the resume output:\n{_text(child)}"
    finally:
        subprocess.run(
            [coi_binary, "container", "delete", container, "--force"],
            capture_output=True,
            timeout=30,
        )
