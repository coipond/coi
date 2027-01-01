"""
Helpers for the tests that check coi containers on one Incus bridge cannot
reach each other (tests/network/test_sibling_*.py and friends).

Two containers on one bridge talk directly at L2, and security.port_isolation
on eth0 drops that. Root in a container can instead route a sibling's address
via the gateway: the host routes the packet back out onto the same bridge,
where port isolation lets it through. The sibling's replies go back directly
and are dropped, so this is one-way delivery (a TCP connect fails either way);
the tests check it with UDP. Every coi container gets a chain on the bridge
output hook that drops what the host sends onto the bridge with the
container's address (internal/network/hairpin.go).
"""

import contextlib
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid

import pytest

from support.helpers import container_ipv4

LISTEN_PORT = 8099
NODE_SERVER = f"require('http').createServer((q,s)=>s.end('ok')).listen({LISTEN_PORT},'0.0.0.0')"

UDP_PORT = 9099
UDP_LOG = "/tmp/coi-udp-received"

RESTRICTED = '[network]\nmode = "restricted"\n'

LOCAL_ACCESS_CONFIGS = {
    "restricted-local": '[network]\nmode = "restricted"\nallow_local_network_access = true\n',
    "allowlist-local": (
        '[network]\nmode = "allowlist"\nallowed_domains = ["1.1.1.1:443"]\n'
        "allow_local_network_access = true\n"
    ),
}


def coi_exec(coi_binary, container_name, argv, timeout=30):
    """Run a command in a coi container (combined output: coi container exec
    does not keep stdout and stderr apart off a terminal)."""
    return subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def serve(run, label):
    """Start the HTTP listener with run(argv) and wait until it answers on the
    container's own loopback."""
    run(["bash", "-c", f'setsid node -e "{NODE_SERVER}" >/dev/null 2>&1 </dev/null &'])
    for _ in range(20):
        local = run(["curl", "-s", "-m", "2", f"http://127.0.0.1:{LISTEN_PORT}"])
        if "ok" in local.stdout + local.stderr:
            return
        time.sleep(0.5)
    pytest.fail(f"listener on {label} did not come up")


def reaches(coi_binary, container_name, host, port=LISTEN_PORT):
    """Whether container_name gets the listener's answer from host:port."""
    r = coi_exec(coi_binary, container_name, ["curl", "-s", "-m", "4", f"http://{host}:{port}"])
    return "ok" in r.stdout + r.stderr


def gateway(coi_binary, container_name):
    """The bridge gateway, as the container's default route names it."""
    r = coi_exec(coi_binary, container_name, ["sh", "-c", "ip -4 route show default"])
    parts = (r.stdout + r.stderr).split()
    assert "via" in parts, f"no default route in {container_name}: {r.stdout}{r.stderr}"
    return parts[parts.index("via") + 1]


def route_via_gateway(coi_binary, container_name, ip):
    """Make container_name send traffic for ip to the gateway instead of
    straight across the bridge (what a compromised container's root can do)."""
    r = coi_exec(
        coi_binary,
        container_name,
        [
            "sudo",
            "sh",
            "-c",
            f"gw=$(ip -4 route show default | awk '{{print $3}}'); "
            f'ip route replace {ip}/32 via "$gw" dev eth0',
        ],
    )
    assert r.returncode == 0, f"could not add the route via the gateway: {r.stdout}{r.stderr}"


def udp_listen(coi_binary, container_name):
    """Start a UDP listener in the container that logs each datagram."""
    js = (
        "require('dgram').createSocket('udp4')"
        f".on('message',()=>require('fs').appendFileSync('{UDP_LOG}','x\\n'))"
        f".bind({UDP_PORT})"
    )
    coi_exec(
        coi_binary,
        container_name,
        ["bash", "-c", f'rm -f {UDP_LOG}; setsid node -e "{js}" >/dev/null 2>&1 </dev/null &'],
    )
    time.sleep(1)


def udp_send(coi_binary, container_name, ip, count=5):
    """Send count datagrams from the container to ip."""
    js = (
        "const s=require('dgram').createSocket('udp4');let n=0;"
        f"const f=()=>s.send('x',{UDP_PORT},'{ip}',()=>{{if(++n<{count})setTimeout(f,100);else s.close()}});f()"
    )
    r = coi_exec(coi_binary, container_name, ["node", "-e", js])
    assert r.returncode == 0, f"could not send UDP from {container_name}: {r.stdout}{r.stderr}"


def udp_received(coi_binary, container_name):
    """How many datagrams the container's UDP listener has logged."""
    time.sleep(1)
    r = coi_exec(coi_binary, container_name, ["sh", "-c", f"cat {UDP_LOG} 2>/dev/null | wc -l"])
    return int((r.stdout + r.stderr).strip().split()[-1] or 0)


def hairpin_packets(container_name):
    """Packets the container's hairpin chain dropped; -1 without the chain."""
    r = subprocess.run(
        ["sudo", "-n", "nft", "list", "chain", "bridge", "coi", f"coi-hp-{container_name}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    m = re.search(r"packets (\d+)", r.stdout) if r.returncode == 0 else None
    return int(m.group(1)) if m else -1


class CoiSessions:
    """Starts background coi shells, each with its own trusted config file."""

    def __init__(self, coi_binary, workspace_dir):
        self.coi_binary = coi_binary
        self.workspace_dir = workspace_dir
        self.configs = {}

    def start(self, network_toml):
        """Start a container with the config given; return its name."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            f.write(network_toml)
            config_file = f.name
        env = os.environ.copy()
        env["COI_CONFIG"] = config_file
        result = subprocess.run(
            [self.coi_binary, "shell", "--workspace", self.workspace_dir, "--background"],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
            check=False,
        )
        output = result.stdout + result.stderr
        if result.returncode != 0:
            os.unlink(config_file)
            raise AssertionError(f"Failed to start container: {output}")
        for line in output.splitlines():
            if "Container: " in line:
                name = line.split("Container: ")[1].strip()
                assert name not in self.configs, "could not start a distinct container"
                self.configs[name] = config_file
                return name
        os.unlink(config_file)
        raise AssertionError(f"Could not find container name in output: {output}")

    def victim(self):
        """Start a restricted container serving the HTTP and UDP listeners;
        return (name, ip)."""
        name = self.start(RESTRICTED)
        ip = container_ipv4(name)
        assert ip, f"no IPv4 for {name}"
        serve(lambda argv: coi_exec(self.coi_binary, name, argv), name)
        udp_listen(self.coi_binary, name)
        return name, ip

    def close(self):
        for config_file in self.configs.values():
            os.unlink(config_file)


@contextlib.contextmanager
def coi_sessions(coi_binary, workspace_dir):
    """Yield a CoiSessions; removes its config files afterwards (the
    cleanup_containers fixture deletes the containers)."""
    sessions = CoiSessions(coi_binary, workspace_dir)
    try:
        yield sessions
    finally:
        sessions.close()


def _incus(*args, check=True, timeout=120):
    r = subprocess.run(["incus", *args], capture_output=True, text=True, timeout=timeout)
    if check:
        assert r.returncode == 0, f"incus {' '.join(args)} failed: {r.stderr}"
    return r


def _firewalld_zone(action, network):
    """Add the bridge to (or remove it from) firewalld's trusted zone, which
    otherwise drops its DHCP. Does nothing where firewalld is not running."""
    if not shutil.which("firewall-cmd"):
        return None
    if subprocess.run(["sudo", "-n", "firewall-cmd", "--state"], capture_output=True).returncode:
        return None
    return subprocess.run(
        ["sudo", "-n", "firewall-cmd", "--zone=trusted", f"--{action}-interface={network}"],
        capture_output=True,
        text=True,
    )


@contextlib.contextmanager
def other_bridge_listener():
    """A non-coi container on a second Incus bridge, serving the listener;
    yields its IPv4. Removes the container and the bridge afterwards."""
    tag = uuid.uuid4().hex[:6]
    network, name = f"coisib{tag}", f"foreign-{tag}-sib"
    try:
        _incus(
            "network", "create", network, "ipv4.address=auto", "ipv4.nat=true", "ipv6.address=none"
        )
        trusted = _firewalld_zone("add", network)
        assert trusted is None or trusted.returncode == 0, trusted.stderr
        _incus("launch", "coi-default", name, "--network", network)
        ip = None
        for _ in range(60):
            ip = container_ipv4(name)
            if ip:
                break
            time.sleep(1)
        assert ip, f"{name} got no IPv4 on {network}"
        serve(lambda argv: _incus("exec", name, "--", *argv, check=False, timeout=30), name)
        yield ip
    finally:
        _incus("delete", "--force", name, check=False, timeout=60)
        _firewalld_zone("remove", network)
        _incus("network", "delete", network, check=False, timeout=60)
