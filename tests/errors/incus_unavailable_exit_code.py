"""
Tests for exit code 3 (incus unavailable) when incus is not on PATH.

coi documents exit 3 for "incus not installed or daemon unreachable"
(internal/cli/errors.go, #806). The commands below run with a PATH that has
no incus binary, and with a throwaway HOME so no user config is read.
"""

import os
import shutil
import subprocess

import pytest

EXIT_INCUS_UNAVAILABLE = 3
NOT_INSTALLED = "incus is not installed — please install Incus first"


def _run_without_incus(coi_binary, args, tmp_path, workspace_dir):
    empty_bin = tmp_path / "bin"
    empty_bin.mkdir(exist_ok=True)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return subprocess.run(
        [coi_binary, *args],
        capture_output=True,
        text=True,
        timeout=30,
        cwd=workspace_dir,
        env={"PATH": str(empty_bin), "HOME": str(home)},
    )


@pytest.mark.parametrize(
    "args",
    [["shell"], ["run", "--", "true"], ["build"]],
    ids=["shell", "run", "build"],
)
def test_command_exits_3_without_incus(coi_binary, tmp_path, workspace_dir, args):
    """
    Flow:
    1. Run the command with no incus on PATH
    2. Verify it exits 3, not the generic 1
    3. Verify it says incus is not installed
    """
    result = _run_without_incus(coi_binary, args, tmp_path, workspace_dir)
    output = result.stderr + result.stdout

    assert result.returncode == EXIT_INCUS_UNAVAILABLE, (
        f"coi {' '.join(args)} without incus should exit {EXIT_INCUS_UNAVAILABLE}, "
        f"got {result.returncode}. Output:\n{output}"
    )
    assert NOT_INSTALLED in output, f"should say incus is not installed. Got:\n{output}"


def test_list_exits_3_without_incus(coi_binary, tmp_path, workspace_dir):
    """
    Flow:
    1. Run coi list with no incus on PATH
    2. Verify it exits 3
    """
    result = _run_without_incus(coi_binary, ["list"], tmp_path, workspace_dir)

    assert result.returncode == EXIT_INCUS_UNAVAILABLE, (
        f"coi list without incus should exit {EXIT_INCUS_UNAVAILABLE}, "
        f"got {result.returncode}. Output:\n{result.stderr}{result.stdout}"
    )


@pytest.mark.parametrize(
    "args",
    [
        ["container", "stop", "ghost"],
        ["container", "delete", "ghost"],
        ["container", "mount", "ghost", "dev", "src", "/mnt/dev"],
        ["container", "list"],
        ["container", "info", "ghost"],
        ["container", "exec", "ghost", "--", "true"],
    ],
    ids=["stop", "delete", "mount", "list", "info", "exec"],
)
def test_container_command_exits_3_without_incus(coi_binary, tmp_path, workspace_dir, args):
    """
    Flow:
    1. Run the container command with no incus on PATH
    2. Verify it exits 3, not the generic 1
    """
    result = _run_without_incus(coi_binary, args, tmp_path, workspace_dir)

    assert result.returncode == EXIT_INCUS_UNAVAILABLE, (
        f"coi {' '.join(args)} without incus should exit {EXIT_INCUS_UNAVAILABLE}, "
        f"got {result.returncode}. Output:\n{result.stderr}{result.stdout}"
    )


def test_file_commands_exit_3_without_incus(coi_binary, tmp_path, workspace_dir):
    """
    Flow:
    1. Create a local file and directory to push
    2. Run coi file push, push -r and pull with no incus on PATH
    3. Verify each exits 3, not the generic 1
    """
    src_file = tmp_path / "f.txt"
    src_file.write_text("x")
    src_dir = tmp_path / "d"
    src_dir.mkdir()

    cases = [
        ["file", "push", str(src_file), "ghost:/f.txt"],
        ["file", "push", "-r", str(src_dir), "ghost:/d"],
        ["file", "pull", "ghost:/f.txt", str(tmp_path / "out")],
    ]
    for args in cases:
        result = _run_without_incus(coi_binary, args, tmp_path, workspace_dir)
        assert result.returncode == EXIT_INCUS_UNAVAILABLE, (
            f"coi {' '.join(args)} without incus should exit {EXIT_INCUS_UNAVAILABLE}, "
            f"got {result.returncode}. Output:\n{result.stderr}{result.stdout}"
        )


@pytest.mark.skipif(shutil.which("incus") is None, reason="needs the incus client")
def test_container_commands_exit_3_when_daemon_unreachable(coi_binary, tmp_path):
    """
    Flow:
    1. Point INCUS_SOCKET at a path that does not exist
    2. Run coi container list and coi container stop
    3. Verify both exit 3: the client's own daemon-down text is classified
    """
    env = dict(os.environ, INCUS_SOCKET=str(tmp_path / "no-such-socket"))
    for args in (["container", "list"], ["container", "stop", "ghost"]):
        result = subprocess.run(
            [coi_binary, *args],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        assert result.returncode == EXIT_INCUS_UNAVAILABLE, (
            f"coi {' '.join(args)} with an unreachable daemon should exit "
            f"{EXIT_INCUS_UNAVAILABLE}, got {result.returncode}. "
            f"Output:\n{result.stderr}{result.stdout}"
        )
