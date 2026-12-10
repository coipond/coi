"""
Helpers for the tests that check a restricted or allowlist coi container and a
container coi did not create, on the same Incus bridge, cannot reach each
other (tests/network/test_foreign_*.py, test_bridge_isolation_*.py).

security.port_isolation only keeps two isolated bridge ports apart. A plain
Incus container has no such flag, so restricted and allowlist containers get a
chain in the bridge coi table (coi-iso-<name>) that drops every frame the
bridge switches from or to their veth (internal/network/bridge_isolation.go).
"""

import contextlib
import os
import subprocess
import tempfile
import time
import uuid

import pytest

from support.helpers import container_ipv4

LISTEN_PORT = 8099
NODE_SERVER = f"require('http').createServer((q,s)=>s.end('ok')).listen({LISTEN_PORT},'0.0.0.0')"
SERVE = f'setsid node -e "{NODE_SERVER}" >/dev/null 2>&1 </dev/null &'

CONFIGS = {
    "restricted": '[network]\nmode = "restricted"\n',
    "restricted-local": '[network]\nmode = "restricted"\nallow_local_network_access = true\n',
    "allowlist-local": (
        '[network]\nmode = "allowlist"\nallowed_domains = ["1.1.1.1:443"]\n'
        "allow_local_network_access = true\n"
    ),
}


def incus(*args, check=True, timeout=120):
    r = subprocess.run(["incus", *args], capture_output=True, text=True, timeout=timeout)
    if check:
        assert r.returncode == 0, f"incus {' '.join(args)} failed: {r.stderr}"
    return r


def coi_exec(coi_binary, name, argv, timeout=30):
    """Run a command in a coi container (combined output)."""
    return subprocess.run(
        [coi_binary, "container", "exec", name, "--", *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def wait_listening(run, label):
    """Wait until the listener started with run(argv) answers on loopback."""
    for _ in range(20):
        r = run(["curl", "-s", "-m", "2", f"http://127.0.0.1:{LISTEN_PORT}"])
        if "ok" in r.stdout + r.stderr:
            return
        time.sleep(0.5)
    pytest.fail(f"listener on {label} did not come up")


def bridge_chain(name):
    """The listing of the container's bridge isolation chain, "" without one."""
    r = subprocess.run(
        ["sudo", "-n", "nft", "list", "chain", "bridge", "coi", f"coi-iso-{name}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return r.stdout if r.returncode == 0 else ""


@contextlib.contextmanager
def coi_container(coi_binary, workspace_dir, network_toml):
    """Start a background coi shell with the config given; yield its name.
    Removes the config file afterwards (cleanup_containers deletes the
    container)."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
        f.write(network_toml)
        config_file = f.name
    try:
        env = os.environ.copy()
        env["COI_CONFIG"] = config_file
        r = subprocess.run(
            [coi_binary, "shell", "--workspace", workspace_dir, "--background"],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
            check=False,
        )
        output = r.stdout + r.stderr
        assert r.returncode == 0, f"Failed to start container: {output}"
        names = [
            ln.split("Container: ")[1].strip() for ln in output.splitlines() if "Container: " in ln
        ]
        assert names, f"Could not find container name in output: {output}"
        yield names[0]
    finally:
        os.unlink(config_file)


@contextlib.contextmanager
def foreign_listener():
    """A plain Incus container (no port isolation) on the default bridge,
    serving the listener; yields (name, ip). Deletes it afterwards."""
    name = f"foreign-{uuid.uuid4().hex[:6]}-iso"
    try:
        incus("launch", "coi-default", name)
        ip = None
        for _ in range(60):
            ip = container_ipv4(name)
            if ip:
                break
            time.sleep(1)
        assert ip, f"{name} got no IPv4"
        incus("exec", name, "--", "bash", "-c", SERVE, check=False, timeout=30)
        wait_listening(lambda argv: incus("exec", name, "--", *argv, check=False), name)
        yield name, ip
    finally:
        incus("delete", "--force", name, check=False, timeout=60)
