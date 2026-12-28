"""
Test for coi tmux send - the text reaches the pane byte for byte.

Tests that:
1. Text with $ and backticks is typed literally, not expanded by a shell
2. Text equal to a tmux key name (Enter) is typed as text, not sent as a key
3. Text ending in ';' keeps the ';'
4. Multi-line text arrives line by line and empty text types nothing
"""

import subprocess

from support.helpers import calculate_container_name, wait_for


def _exec_code_user(coi_binary, container_name, *args):
    return subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            "--capture",
            "--user",
            "1000",
            "--group",
            "1000",
            container_name,
            "--",
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )


def _send(coi_binary, container_name, text):
    return subprocess.run(
        [coi_binary, "tmux", "send", container_name, text],
        capture_output=True,
        text=True,
        timeout=30,
    )


def _capture(coi_binary, container_name):
    result = subprocess.run(
        [coi_binary, "tmux", "capture", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"coi tmux capture failed. stderr: {result.stderr}"
    return result.stdout


def test_tmux_send_literal_text(coi_binary, cleanup_containers, workspace_dir):
    """
    coi tmux send types the text exactly as given: no shell expands $ or
    backticks, a text equal to a key name is typed as text, a trailing ';'
    survives, multi-line text arrives line by line, and empty text types
    nothing but submits.

    Flow:
    1. Launch a container and start a tmux session running cat as the code
       user; cat echoes every typed byte into the pane
    2. Send texts with $HOME, backticks, the word Enter, a trailing ';', a
       backslash before it and a newline; after each, coi tmux capture shows
       it verbatim
    3. Send empty text: the send succeeds and the pane shows nothing new
    4. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    tmux_session = f"coi-{container_name}"

    # === Phase 1: Launch container, wait until it answers an exec ===

    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"

    assert wait_for(lambda: _exec_code_user(coi_binary, container_name, "true").returncode == 0), (
        "container never answered an exec"
    )

    # === Phase 2: tmux session running cat, literal texts arrive verbatim ===

    result = _exec_code_user(
        coi_binary, container_name, "tmux", "new-session", "-d", "-s", tmux_session, "cat"
    )
    assert result.returncode == 0, f"Tmux session creation should succeed. stderr: {result.stderr}"

    for text in ["costs $HOME `date`", "Enter", "x;", "x\\;", "-n", "line-one\nline-two"]:
        result = _send(coi_binary, container_name, text)
        assert result.returncode == 0, f"Tmux send should succeed. stderr: {result.stderr}"
        assert wait_for(lambda text=text: text in _capture(coi_binary, container_name)), (
            f"pane never showed {text!r} byte for byte:\n{_capture(coi_binary, container_name)}"
        )

    # === Phase 3: empty text submits without typing anything ===

    before = _capture(coi_binary, container_name).rstrip()
    result = _send(coi_binary, container_name, "")
    assert result.returncode == 0, f"Tmux send should succeed. stderr: {result.stderr}"
    assert "Sent command to session" in result.stdout, (
        f"Should confirm command sent. Got:\n{result.stdout}"
    )
    assert wait_for(lambda: _capture(coi_binary, container_name).rstrip() == before), (
        "empty text typed something into the pane"
    )

    # === Phase 4: Cleanup ===

    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
