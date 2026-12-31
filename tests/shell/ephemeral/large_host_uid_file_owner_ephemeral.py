"""
Test for coi shell - a host user with a UID above 65535 gets its tool
credentials, config and resumed session files in the container owned by the
code user.

Tests that:
1. A host user with UID 200000 and a root:200000:1 delegation in /etc/subuid
   and /etc/subgid starts `coi shell --background`
2. ~/.claude/.credentials.json and ~/.claude.json arrive owned by 1000:1000
3. `coi shell --resume=<id> --background` restores a saved ~/.claude with a
   file and a memory path (projects/) owned by 1000:1000. The new container is
   UID-isolated (65536 IDs), so a push that sends the host UID 200000 fails
   and the files are missing.

The delegation needs an Incus restart. The test restores /etc/subuid,
/etc/subgid and the socket mode, and restarts Incus again at the end.
"""

import json
import os
import shutil
import time

import pytest

from support.helpers import (
    calculate_container_name,
    container_prefix,
    exec_in,
    read_root_file,
    restore_root_file,
    sudo_ok,
    sudo_run,
    write_root_file,
)

LARGE_UID = 200000
USER = "coilargeuid"
HOME = f"/home/{USER}"
COI = "/usr/local/bin/coi-largeuid"
# Fedora's Incus package listens under /run/incus.
_FEDORA_SOCKET = "/run/incus/unix.socket"
SOCKET = _FEDORA_SOCKET if os.path.exists(_FEDORA_SOCKET) else "/var/lib/incus/unix.socket"
SESSION_ID = "3f2a9c1e-7b4d-4e8a-9c6f-1d2e3f4a5b6c"
# A clean environment: CI runners export XDG_CONFIG_HOME=/home/runner/.config,
# which the incus client prefers over HOME and cannot read as this user.
USER_ENV = [
    "env",
    "-i",
    f"HOME={HOME}",
    f"USER={USER}",
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
]


def _restart_incus(socket_mode):
    """Restart Incus, wait until it answers, then put back the socket mode."""
    sudo_run("systemctl", "restart", "incus", check=False, timeout=120)
    deadline = time.time() + 120
    while time.time() < deadline:
        if sudo_run("incus", "list", "--format", "csv", check=False).returncode == 0:
            break
        time.sleep(1)
    else:
        pytest.fail("Incus did not come back within 120s after a restart")
    if socket_mode:
        sudo_run("chmod", socket_mode, SOCKET, check=False)


def _wait_incus_as_user():
    """Wait until the user's incus client reaches the daemon, or fail with why."""
    deadline = time.time() + 60
    while True:
        r = sudo_run("-u", USER, *USER_ENV, "incus", "--project", "default", "info", check=False)
        if r.returncode == 0:
            return
        if time.time() >= deadline:
            socket = sudo_run("ls", "-l", SOCKET, check=False).stdout
            ids = sudo_run("-u", USER, "id", check=False).stdout
            pytest.fail(
                f"incus info as {USER} kept failing for 60s: {r.stderr}\nsocket: {socket}id: {ids}"
            )
        time.sleep(1)


def _as_user(args, cwd):
    """Run coi as the large-UID user in cwd (its home is not readable by us)."""
    env = [
        "COI_USE_DUMMY=1",
        "COI_TRUST_ALL=1",
        f"COI_CONTAINER_PREFIX={container_prefix()}",
    ]
    script = 'cd "$1" && shift && exec "$@"'
    return sudo_run(
        "-u",
        USER,
        "sh",
        "-c",
        script,
        "sh",
        cwd,
        *USER_ENV,
        *env,
        COI,
        *args,
        timeout=300,
        check=False,
    )


def _assert_code_owned(coi_binary, container_name, paths, context=""):
    """Assert each path exists in the container and is owned by 1000:1000."""
    _, out = exec_in(coi_binary, container_name, "stat -c '%u:%g %n' " + " ".join(paths))
    for path in paths:
        assert f"1000:1000 {path}" in out, (
            f"{path} should exist owned by the code user (1000:1000), got:\n{out}\n{context}"
        )


def test_large_host_uid_files_owned_by_code(coi_binary):
    if not sudo_ok("true"):
        pytest.skip("passwordless sudo required to add a user and edit /etc/subuid")
    if shutil.which("systemctl") is None:
        pytest.skip("systemctl required to restart Incus")

    orig_uid, orig_gid = read_root_file("/etc/subuid"), read_root_file("/etc/subgid")
    socket_mode = sudo_run("stat", "-c", "%a", SOCKET, check=False).stdout.strip()
    workspace = f"{HOME}/workspace"
    container_name = calculate_container_name(workspace, 1)
    try:
        # -l skips the lastlog/faillog entries at the UID's offset; a CI run
        # once took over 30s here.
        r = sudo_run(
            "useradd",
            "-l",
            "-m",
            "-u",
            str(LARGE_UID),
            "-U",
            "-s",
            "/bin/bash",
            USER,
            check=False,
            timeout=120,
        )
        assert r.returncode == 0, f"useradd failed: {r.stderr}"
        sudo_run("usermod", "-aG", "incus-admin", USER, check=False)
        r = sudo_run("install", "-m", "0755", coi_binary, COI, check=False)
        assert r.returncode == 0, f"installing coi failed: {r.stderr}"

        delegation = f"root:{LARGE_UID}:1\n".encode()
        for path, original in (("/etc/subuid", orig_uid), ("/etc/subgid", orig_gid)):
            base = original or b""
            if base and not base.endswith(b"\n"):
                base += b"\n"
            write_root_file(path, base + delegation)
        _restart_incus(socket_mode)

        setup = (
            f"mkdir -p {workspace} {HOME}/.claude {HOME}/.coi && "
            f'echo \'{{"token":"large-uid"}}\' > {HOME}/.claude/.credentials.json && '
            f"chmod 600 {HOME}/.claude/.credentials.json && "
            f"echo '{{\"numStartups\":1}}' > {HOME}/.claude.json && "
            f'printf \'[network]\\nmode = "open"\\nuse_sudo = false\\n'
            f"block_metadata_endpoint = false\\n' > {HOME}/.coi/config.toml"
        )
        r = sudo_run("-u", USER, "sh", "-c", setup, check=False)
        assert r.returncode == 0, f"seeding the user's home failed: {r.stderr}"

        _wait_incus_as_user()
        started = _as_user(["shell", "--background"], cwd=workspace)
        assert started.returncode == 0, (
            f"coi shell as UID {LARGE_UID} should start.\n"
            f"stdout: {started.stdout}\nstderr: {started.stderr}"
        )

        _assert_code_owned(
            coi_binary,
            container_name,
            ["/home/code/.claude/.credentials.json", "/home/code/.claude.json"],
        )

        # A saved session, as an earlier ephemeral session would have left it.
        r = sudo_run(
            "incus",
            "--project",
            "default",
            "delete",
            "--force",
            container_name,
            timeout=120,
            check=False,
        )
        assert r.returncode == 0, f"deleting the first container failed: {r.stderr}"
        saved = f"{HOME}/.coi/sessions-claude/{SESSION_ID}"
        metadata = json.dumps(
            {
                "session_id": SESSION_ID,
                "container_name": container_name,
                "persistent": False,
                "workspace": workspace,
            }
        )
        seed = (
            f"mkdir -p {saved}/.claude/projects/-workspace && "
            f"echo probe > {saved}/.claude/coi-resume-probe.txt && "
            f"echo '{{}}' > {saved}/.claude/projects/-workspace/probe.jsonl && "
            f"chmod 600 {saved}/.claude/projects/-workspace/probe.jsonl && "
            f"echo '{metadata}' > {saved}/metadata.json"
        )
        r = sudo_run("-u", USER, "sh", "-c", seed, check=False)
        assert r.returncode == 0, f"seeding the saved session failed: {r.stderr}"

        resumed = _as_user(["shell", f"--resume={SESSION_ID}", "--background"], cwd=workspace)
        assert resumed.returncode == 0, (
            f"coi shell --resume as UID {LARGE_UID} should start.\n"
            f"stdout: {resumed.stdout}\nstderr: {resumed.stderr}"
        )
        _assert_code_owned(
            coi_binary,
            container_name,
            [
                "/home/code/.claude/coi-resume-probe.txt",
                "/home/code/.claude/projects",
                "/home/code/.claude/projects/-workspace/probe.jsonl",
            ],
            context=resumed.stderr,
        )
    finally:
        sudo_run(
            "incus",
            "--project",
            "default",
            "delete",
            "--force",
            container_name,
            timeout=120,
            check=False,
        )
        sudo_run("userdel", "-r", "-f", USER, check=False)
        sudo_run("rm", "-f", COI, check=False)
        restore_root_file("/etc/subuid", orig_uid)
        restore_root_file("/etc/subgid", orig_gid)
        _restart_incus(socket_mode)
