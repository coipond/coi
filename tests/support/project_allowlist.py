"""Shared parts of the tests that a project config cannot defeat the user's
egress allowlist (network_project_*.py)."""

import contextlib
import os
import pathlib
import socket
import subprocess
import sys
import time

from support.helpers import start_background_shell, wait_for_firewall_rules

USER_ALLOWLIST = '[network]\nmode = "allowlist"\nallowed_domains = ["1.1.1.1:443"]\n'


def untrusting_env(tmp_path, user_config):
    """An env whose HOME holds user_config as ~/.coi/config.toml, with
    COI_TRUST_ALL removed.

    tests/conftest.py sets COI_TRUST_ALL for the whole suite, which approves
    every project list: a test of the approval gate must not have it. The user
    side is not COI_CONFIG: that file loads after the project config, so its
    allowlist would win either way and a test would pass without the fix."""
    home = tmp_path / "home"
    (home / ".coi").mkdir(parents=True)
    (home / ".coi" / "config.toml").write_text(user_config)
    env = {**os.environ, "HOME": str(home)}
    env.pop("COI_TRUST_ALL", None)
    return env


def write_project_config(workspace_dir, project_config):
    """Write <workspace>/.coi/config.toml."""
    project_dir = pathlib.Path(workspace_dir) / ".coi"
    project_dir.mkdir(exist_ok=True)
    (project_dir / "config.toml").write_text(project_config)


def launch(coi_binary, workspace_dir, env):
    """Start a background shell in workspace_dir with env; returns (container
    name, the launch's result)."""
    name, result = start_background_shell(
        coi_binary, workspace_dir, env, timeout=180, cwd=workspace_dir
    )
    assert wait_for_firewall_rules(name), f"no firewall rules for {name}"
    return name, result


def launch_with_user_and_project_config(
    coi_binary, workspace_dir, tmp_path, user_config, project_config
):
    """Start a background shell whose user config is a temporary HOME's
    ~/.coi/config.toml and whose project config is <workspace>/.coi/config.toml,
    with nothing approved. Returns (container name, the launch's result)."""
    env = untrusting_env(tmp_path, user_config)
    write_project_config(workspace_dir, project_config)
    return launch(coi_binary, workspace_dir, env)


def coi_trust(coi_binary, workspace_dir, env):
    """Run `coi trust` for the workspace; returns its result."""
    result = subprocess.run(
        [coi_binary, "trust"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=workspace_dir,
    )
    assert result.returncode == 0, f"coi trust failed: {result.stderr}"
    return result


def can_connect(coi_binary, container_name, host, port):
    """True if a TCP connection to host:port succeeds from inside the container
    (bash /dev/tcp; a rejected port fails fast, the rules use `reject`)."""
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "timeout",
            "6",
            "bash",
            "-c",
            f"exec 3<>/dev/tcp/{host}/{port}",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    return result.returncode == 0


def host_gateway():
    """The IPv4 address of the bridge the default Incus profile uses."""
    bridge = subprocess.run(
        ["incus", "profile", "device", "get", "default", "eth0", "network"],
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout.strip()
    addr = subprocess.run(
        ["incus", "network", "get", bridge, "ipv4.address"],
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout.strip()
    assert addr, f"Should find the IPv4 address of bridge {bridge!r}"
    return addr.split("/")[0]


CLOSED_HOST_TEXT = "names an address of this host and opens no port on it"

RESOLVED_HOST_TEXT = "resolves to 127.0.0.1, an address of this host"


def assert_one_closed_host_warning(output, setting, addr, prefix=""):
    """Assert that output warns once, about the setting's entry for host address addr."""
    warning = f"{prefix}Warning: {setting} entry {addr} {CLOSED_HOST_TEXT}"
    assert warning in output, f"Should contain {warning!r}. Got:\n{output}"
    assert output.count(CLOSED_HOST_TEXT) == 1, f"Should warn once. Got:\n{output}"


@contextlib.contextmanager
def host_listener(addr, port):
    """An HTTP listener on addr:port on the host."""
    proc = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(port), "--bind", addr],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError), socket.create_connection((addr, port), timeout=1):
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(f"listener on {addr}:{port} did not come up")
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=10)
