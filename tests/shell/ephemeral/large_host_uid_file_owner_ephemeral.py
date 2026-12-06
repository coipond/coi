"""
Test for coi shell - a host user with a UID above 65535 gets its tool
credentials, config and resumed session files in the container owned by the
code user.

Tests that:
1. A host user with UID 200000 and a root:200000:1 delegation in /etc/subuid
   and /etc/subgid starts `coi shell --background`
2. ~/.claude/.credentials.json and ~/.claude.json arrive owned by 1000:1000
3. `coi shell --resume <id> --background` restores a saved ~/.claude with a
   file and a memory path (projects/) owned by 1000:1000. The new container is
   UID-isolated (65536 IDs), so a push that sends the host UID 200000 fails
   and the files are missing.

The delegation needs an Incus restart. The test restores /etc/subuid,
/etc/subgid and the socket mode, and restarts Incus again at the end.
"""

import json
import os
import shutil
import subprocess
import time

import pytest

from support.helpers import calculate_container_name

LARGE_UID = 200000
USER = "coilargeuid"
HOME = f"/home/{USER}"
COI = "/usr/local/bin/coi-largeuid"
SOCKET = "/var/lib/incus/unix.socket"
SESSION_ID = "57063aaa-0000-4000-8000-000000000001"


def _sudo(*args, **kwargs):
    return subprocess.run(["sudo", "-n", *args], capture_output=True, text=True, **kwargs)


def _read(path):
    r = _sudo("cat", path)
    return r.stdout if r.returncode == 0 else None


def _write(path, content):
    subprocess.run(
        ["sudo", "-n", "tee", path], input=content, capture_output=True, text=True, check=True
    )


def _restore(path, original):
    if original is None:
        _sudo("rm", "-f", path)
    else:
        _write(path, original)


def _restart_incus(socket_mode):
    """Restart Incus, wait until it answers, then put back the socket mode."""
    _sudo("systemctl", "restart", "incus")
    deadline = time.time() + 120
    while time.time() < deadline:
        if _sudo("incus", "list", "--format", "csv").returncode == 0:
            break
        time.sleep(1)
    else:
        pytest.fail("Incus did not come back within 120s after a restart")
    if socket_mode:
        _sudo("chmod", socket_mode, SOCKET)


def _as_user(args, cwd):
    """Run coi as the large-UID user in cwd (its home is not readable by us)."""
    env = [
        f"HOME={HOME}",
        "COI_USE_DUMMY=1",
        "COI_TRUST_ALL=1",
        f"COI_CONTAINER_PREFIX={os.environ.get('COI_CONTAINER_PREFIX', 'coi-')}",
    ]
    script = 'cd "$1" && shift && exec "$@"'
    return _sudo("-u", USER, "sh", "-c", script, "sh", cwd, "env", *env, COI, *args, timeout=300)


def _assert_code_owned(container_name, paths, context=""):
    """Assert each path exists in the container and is owned by 1000:1000."""
    stat = _sudo(
        "incus",
        "--project",
        "default",
        "exec",
        container_name,
        "--",
        "stat",
        "-c",
        "%u:%g %n",
        *paths,
        timeout=60,
    )
    for path in paths:
        assert f"1000:1000 {path}" in stat.stdout, (
            f"{path} should exist owned by the code user (1000:1000), got:\n"
            f"{stat.stdout}{stat.stderr}\n{context}"
        )


def test_large_host_uid_files_owned_by_code(coi_binary):
    if _sudo("true").returncode != 0:
        pytest.skip("passwordless sudo required to add a user and edit /etc/subuid")
    if shutil.which("systemctl") is None:
        pytest.skip("systemctl required to restart Incus")

    orig_uid, orig_gid = _read("/etc/subuid"), _read("/etc/subgid")
    socket_mode = _sudo("stat", "-c", "%a", SOCKET).stdout.strip()
    workspace = f"{HOME}/workspace"
    container_name = calculate_container_name(workspace, 1)
    try:
        r = _sudo("useradd", "-m", "-u", str(LARGE_UID), "-U", "-s", "/bin/bash", USER)
        assert r.returncode == 0, f"useradd failed: {r.stderr}"
        _sudo("usermod", "-aG", "incus-admin", USER)
        r = _sudo("install", "-m", "0755", coi_binary, COI)
        assert r.returncode == 0, f"installing coi failed: {r.stderr}"

        delegation = f"root:{LARGE_UID}:1\n"
        for path, original in (("/etc/subuid", orig_uid), ("/etc/subgid", orig_gid)):
            base = original or ""
            if base and not base.endswith("\n"):
                base += "\n"
            _write(path, base + delegation)
        _restart_incus(socket_mode)

        setup = (
            f"mkdir -p {workspace} {HOME}/.claude {HOME}/.coi && "
            f'echo \'{{"token":"large-uid"}}\' > {HOME}/.claude/.credentials.json && '
            f"chmod 600 {HOME}/.claude/.credentials.json && "
            f"echo '{{\"numStartups\":1}}' > {HOME}/.claude.json && "
            f'printf \'[network]\\nmode = "open"\\nuse_sudo = false\\n'
            f"block_metadata_endpoint = false\\n' > {HOME}/.coi/config.toml"
        )
        r = _sudo("-u", USER, "sh", "-c", setup)
        assert r.returncode == 0, f"seeding the user's home failed: {r.stderr}"

        started = _as_user(["shell", "--background"], cwd=workspace)
        assert started.returncode == 0, (
            f"coi shell as UID {LARGE_UID} should start.\n"
            f"stdout: {started.stdout}\nstderr: {started.stderr}"
        )

        _assert_code_owned(
            container_name, ["/home/code/.claude/.credentials.json", "/home/code/.claude.json"]
        )

        # A saved session, as an earlier ephemeral session would have left it.
        r = _sudo("incus", "--project", "default", "delete", "--force", container_name, timeout=120)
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
        r = _sudo("-u", USER, "sh", "-c", seed)
        assert r.returncode == 0, f"seeding the saved session failed: {r.stderr}"

        resumed = _as_user(["shell", "--resume", SESSION_ID, "--background"], cwd=workspace)
        assert resumed.returncode == 0, (
            f"coi shell --resume as UID {LARGE_UID} should start.\n"
            f"stdout: {resumed.stdout}\nstderr: {resumed.stderr}"
        )
        _assert_code_owned(
            container_name,
            [
                "/home/code/.claude/coi-resume-probe.txt",
                "/home/code/.claude/projects",
                "/home/code/.claude/projects/-workspace/probe.jsonl",
            ],
            context=resumed.stderr,
        )
    finally:
        _sudo("incus", "--project", "default", "delete", "--force", container_name, timeout=120)
        _sudo("userdel", "-r", "-f", USER)
        _sudo("rm", "-f", COI)
        _restore("/etc/subuid", orig_uid)
        _restore("/etc/subgid", orig_gid)
        _restart_incus(socket_mode)
