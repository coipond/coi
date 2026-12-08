"""
Integration tests: a restricted or allowlist coi container and a container
coi did not create, on the same Incus bridge, cannot reach each other.

security.port_isolation only keeps two isolated bridge ports apart. A plain
Incus container has no such flag, so before this change it and a coi container
reached each other directly at L2, a path the ip coi forward chain never sees.
Restricted and allowlist containers now get a chain in the bridge coi table
(coi-iso-<name>) that drops every frame the bridge switches from or to their
veth (internal/network/bridge_isolation.go). Traffic to the host (gateway,
DHCP, DNS, routed egress) is not switched between ports and keeps working.

Open mode is unchanged: it opts into unrestricted networking.
"""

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


def _incus(*args, check=True, timeout=120):
    r = subprocess.run(["incus", *args], capture_output=True, text=True, timeout=timeout)
    if check:
        assert r.returncode == 0, f"incus {' '.join(args)} failed: {r.stderr}"
    return r


def _coi_exec(coi_binary, name, argv, timeout=30):
    return subprocess.run(
        [coi_binary, "container", "exec", name, "--", *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _wait_listening(run, label):
    """Wait until the listener started with run(argv) answers on loopback."""
    for _ in range(20):
        r = run(["curl", "-s", "-m", "2", f"http://127.0.0.1:{LISTEN_PORT}"])
        if "ok" in r.stdout + r.stderr:
            return
        time.sleep(0.5)
    pytest.fail(f"listener on {label} did not come up")


def _start(coi_binary, workspace_dir, network_toml):
    """Start a background coi shell; return (container name, config file)."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
        f.write(network_toml)
        config_file = f.name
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
    for line in output.splitlines():
        if "Container: " in line:
            return line.split("Container: ")[1].strip(), config_file
    raise AssertionError(f"Could not find container name in output: {output}")


@pytest.fixture
def foreign():
    """A plain Incus container (no port isolation) on the default bridge,
    serving the listener; yields (name, ip)."""
    name = f"foreign-{uuid.uuid4().hex[:6]}-iso"
    try:
        _incus("launch", "coi-default", name)
        ip = None
        for _ in range(60):
            ip = container_ipv4(name)
            if ip:
                break
            time.sleep(1)
        assert ip, f"{name} got no IPv4"
        _incus("exec", name, "--", "bash", "-c", SERVE, check=False, timeout=30)
        _wait_listening(lambda argv: _incus("exec", name, "--", *argv, check=False), name)
        yield name, ip
    finally:
        _incus("delete", "--force", name, check=False, timeout=60)


@pytest.fixture
def started(coi_binary, workspace_dir, cleanup_containers):
    """start(network_toml) launches a coi container; config files are removed
    afterwards (cleanup_containers deletes the containers)."""
    configs = []

    def start(network_toml):
        name, config_file = _start(coi_binary, workspace_dir, network_toml)
        configs.append(config_file)
        return name

    yield start
    for config_file in configs:
        os.unlink(config_file)


def _bridge_chain(name):
    r = subprocess.run(
        ["sudo", "-n", "nft", "list", "chain", "bridge", "coi", f"coi-iso-{name}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return r.stdout if r.returncode == 0 else ""


@pytest.mark.parametrize("mode", list(CONFIGS), ids=list(CONFIGS))
def test_coi_container_and_foreign_container_cannot_reach_each_other(
    coi_binary, started, foreign, mode
):
    """Neither side reaches the other through the bridge, in either direction,
    also with allow_local_network_access."""
    foreign_name, foreign_ip = foreign
    name = started(CONFIGS[mode])
    ip = container_ipv4(name)
    assert ip, f"no IPv4 for {name}"
    assert "drop" in _bridge_chain(name), f"{name} has no bridge isolation chain"

    reached = _coi_exec(
        coi_binary, name, ["curl", "-s", "-m", "4", f"http://{foreign_ip}:{LISTEN_PORT}"]
    )
    assert "ok" not in reached.stdout + reached.stderr, (
        f"{mode} container {name} reached foreign container {foreign_ip}"
    )

    _coi_exec(coi_binary, name, ["bash", "-c", SERVE])
    _wait_listening(lambda argv: _coi_exec(coi_binary, name, argv), name)
    back = _incus(
        "exec",
        foreign_name,
        "--",
        "curl",
        "-s",
        "-m",
        "4",
        f"http://{ip}:{LISTEN_PORT}",
        check=False,
    )
    assert "ok" not in back.stdout + back.stderr, (
        f"foreign container reached {mode} container {name} at {ip}"
    )


def test_bridge_isolation_keeps_internet(coi_binary, started, foreign):
    """The chain leaves routed traffic alone: a restricted container still
    reaches the internet through the gateway."""
    del foreign  # a neighbour on the bridge, so there is something to isolate from
    name = started(CONFIGS["restricted"])
    r = _coi_exec(
        coi_binary,
        name,
        ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", "https://1.1.1.1"],
    )
    if r.returncode != 0 and "000" in r.stdout:
        pytest.skip("no internet egress in this environment")
    assert r.returncode == 0, f"restricted container lost internet egress: {r.stdout}{r.stderr}"


def test_bridge_isolation_removed_on_shutdown(coi_binary, started):
    """coi shutdown removes the container's bridge isolation chain."""
    name = started(CONFIGS["restricted"])
    assert _bridge_chain(name), f"{name} has no bridge isolation chain"
    r = subprocess.run(
        [coi_binary, "shutdown", "--force", name],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert r.returncode == 0, f"coi shutdown failed: {r.stderr}"
    assert not _bridge_chain(name), f"bridge isolation chain of {name} left after shutdown"


def test_open_mode_unchanged(coi_binary, started, foreign):
    """Open mode adds no bridge isolation chain: it opts into unrestricted
    networking, so a neighbour on the bridge stays reachable."""
    _, foreign_ip = foreign
    name = started('[network]\nmode = "open"\n')
    assert not _bridge_chain(name), f"open-mode container {name} got a bridge isolation chain"
    r = _coi_exec(coi_binary, name, ["curl", "-s", "-m", "4", f"http://{foreign_ip}:{LISTEN_PORT}"])
    assert "ok" in r.stdout + r.stderr, "open mode should still reach a neighbour on the bridge"
