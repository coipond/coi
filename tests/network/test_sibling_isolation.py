"""
Integration tests: coi containers cannot reach each other, also with
allow_local_network_access.

Two containers on one Incus bridge talk directly at L2, and
security.port_isolation on eth0 drops that. Root in a container can instead
route a sibling's address via the gateway: the host then routes the packet back
out onto the same bridge, where port isolation lets it through (it leaves from
the bridge's own port). The forward chain accepted it whenever the sender's
rules accept the bridge subnet: allow_local_network_access, restricted mode
with block_private_networks = false, open and learn mode. The receiver's
replies pass on the shared conntrack accept, so its own mode did not protect
it. Every coi container now rejects traffic forwarded from it back out onto its
own bridge (internal/network/sibling.go).

A container on ANOTHER Incus bridge is reached by ordinary routing. That is
LAN traffic, which allow_local_network_access opens on purpose, and the last
test pins that behavior.
"""

import os
import subprocess
import tempfile
import time
import uuid

import pytest

from support.helpers import container_ipv4, count_forward_rules, forward_rule_packets

LISTEN_PORT = 8099
NODE_SERVER = f"require('http').createServer((q,s)=>s.end('ok')).listen({LISTEN_PORT},'0.0.0.0')"


def _start(coi_binary, workspace_dir, network_toml):
    """Start a background coi shell with the [network] config given; return
    (container name, config file)."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
        f.write(network_toml)
        config_file = f.name
    env = os.environ.copy()
    env["COI_CONFIG"] = config_file
    result = subprocess.run(
        [coi_binary, "shell", "--workspace", workspace_dir, "--background"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
        check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"Failed to start container: {output}"
    for line in output.splitlines():
        if "Container: " in line:
            return line.split("Container: ")[1].strip(), config_file
    raise AssertionError(f"Could not find container name in output: {output}")


def _exec(coi_binary, container_name, argv, timeout=30):
    """Run a command in a coi container (combined output: coi container exec
    does not keep stdout and stderr apart off a terminal)."""
    return subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _serve(run, label):
    """Start the HTTP listener with run(argv) and wait until it answers on the
    container's own loopback."""
    run(["bash", "-c", f'setsid node -e "{NODE_SERVER}" >/dev/null 2>&1 </dev/null &'])
    for _ in range(20):
        local = run(["curl", "-s", "-m", "2", f"http://127.0.0.1:{LISTEN_PORT}"])
        if "ok" in local.stdout + local.stderr:
            return
        time.sleep(0.5)
    pytest.fail(f"listener on {label} did not come up")


def _reaches(coi_binary, container_name, ip):
    """Whether container_name gets the listener's answer from ip."""
    r = _exec(coi_binary, container_name, ["curl", "-s", "-m", "4", f"http://{ip}:{LISTEN_PORT}"])
    return "ok" in r.stdout + r.stderr


def _route_via_gateway(coi_binary, container_name, ip):
    """Make container_name send traffic for ip to the gateway instead of
    straight across the bridge (what a compromised container's root can do)."""
    r = _exec(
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


@pytest.fixture
def started(coi_binary, workspace_dir, cleanup_containers):
    """Start coi containers with start(network_toml); removes their config
    files afterwards (cleanup_containers deletes the containers)."""
    configs = []

    def start(network_toml):
        name, config_file = _start(coi_binary, workspace_dir, network_toml)
        configs.append(config_file)
        return name

    yield start
    for config_file in configs:
        os.unlink(config_file)


@pytest.fixture
def victim(coi_binary, started):
    """A restricted coi container with the listener running; yields (name, ip)."""
    name = started('[network]\nmode = "restricted"\n')
    ip = container_ipv4(name)
    assert ip, f"no IPv4 for {name}"
    _serve(lambda argv: _exec(coi_binary, name, argv), name)
    return name, ip


LOCAL_ACCESS_CONFIGS = {
    "restricted-local": '[network]\nmode = "restricted"\nallow_local_network_access = true\n',
    "allowlist-local": (
        '[network]\nmode = "allowlist"\nallowed_domains = ["1.1.1.1:443"]\n'
        "allow_local_network_access = true\n"
    ),
}

ROUTED_CONFIGS = {
    **LOCAL_ACCESS_CONFIGS,
    "restricted-private-open": '[network]\nmode = "restricted"\nblock_private_networks = false\n',
    "open": '[network]\nmode = "open"\n',
    "learn": '[network]\nmode = "learn"\n',
}


@pytest.mark.parametrize("attacker", list(LOCAL_ACCESS_CONFIGS), ids=list(LOCAL_ACCESS_CONFIGS))
def test_sibling_unreachable_directly_with_local_access(coi_binary, started, victim, attacker):
    """Port isolation keeps a sibling unreachable at L2, also when the sender
    may reach the local network."""
    victim_name, victim_ip = victim
    a = started(LOCAL_ACCESS_CONFIGS[attacker])
    assert a != victim_name, "could not start a distinct second container"
    assert not _reaches(coi_binary, a, victim_ip), (
        f"{attacker} container {a} reached sibling {victim_ip} directly"
    )


@pytest.mark.parametrize("attacker", list(ROUTED_CONFIGS), ids=list(ROUTED_CONFIGS))
def test_sibling_unreachable_via_gateway_route(coi_binary, started, victim, attacker):
    """A route via the gateway does not reach a restricted sibling, whatever
    the sender's mode, and the sibling reject is what stops it."""
    victim_name, victim_ip = victim
    a = started(ROUTED_CONFIGS[attacker])
    assert a != victim_name, "could not start a distinct second container"
    a_ip = container_ipv4(a)
    assert a_ip, f"no IPv4 for {a}"

    _route_via_gateway(coi_binary, a, victim_ip)
    assert count_forward_rules(a_ip, "oifname") == 2, (
        f"{a} should carry the sibling reject (TCP reset + reject)"
    )
    assert not _reaches(coi_binary, a, victim_ip), (
        f"{attacker} container {a} reached sibling {victim_ip} through the gateway"
    )
    # The packet did take the routed path and met the reject: the test checks
    # what it claims to, not a route that silently failed to apply.
    assert forward_rule_packets(a_ip, "oifname") > 0, (
        "no packet hit the sibling reject; the route via the gateway was not taken"
    )


def test_hosts_entry_naming_sibling_does_not_open_route(coi_binary, started, victim):
    """A [[network.hosts]] accept is inserted ahead of the sibling reject; it
    must not accept the routed path to a sibling's address."""
    _, victim_ip = victim
    a = started(
        '[network]\nmode = "restricted"\n\n'
        f'[[network.hosts]]\nip = "{victim_ip}"\nhostnames = ["sibling.test"]\n'
        f"ports = [{LISTEN_PORT}]\n"
    )
    _route_via_gateway(coi_binary, a, victim_ip)
    assert not _reaches(coi_binary, a, victim_ip), (
        f"a [[network.hosts]] entry for sibling {victim_ip} opened the route via the gateway"
    )


@pytest.fixture
def other_bridge_listener():
    """A non-coi container on a second Incus bridge, serving the listener;
    yields its IPv4. Removes the container and the bridge afterwards."""
    tag = uuid.uuid4().hex[:6]
    network, name = f"coisib{tag}", f"foreign-{tag}-sib"

    def incus(*args, check=True, timeout=120):
        r = subprocess.run(["incus", *args], capture_output=True, text=True, timeout=timeout)
        if check:
            assert r.returncode == 0, f"incus {' '.join(args)} failed: {r.stderr}"
        return r

    try:
        incus(
            "network", "create", network, "ipv4.address=auto", "ipv4.nat=true", "ipv6.address=none"
        )
        incus("launch", "coi-default", name, "--network", network)
        ip = None
        for _ in range(60):
            ip = container_ipv4(name)
            if ip:
                break
            time.sleep(1)
        assert ip, f"{name} got no IPv4 on {network}"
        _serve(lambda argv: incus("exec", name, "--", *argv, check=False, timeout=30), name)
        yield ip
    finally:
        incus("delete", "--force", name, check=False, timeout=60)
        incus("network", "delete", network, check=False, timeout=60)


@pytest.mark.parametrize("local_access", [True, False], ids=["local-access", "no-local-access"])
def test_other_bridge_follows_local_access(
    coi_binary, started, other_bridge_listener, local_access
):
    """A container on another Incus bridge is LAN: reachable with
    allow_local_network_access, unreachable without it."""
    toml = '[network]\nmode = "restricted"\n'
    if local_access:
        toml += "allow_local_network_access = true\n"
    a = started(toml)
    reached = _reaches(coi_binary, a, other_bridge_listener)
    assert reached == local_access, (
        f"container on another bridge ({other_bridge_listener}) reachable={reached}, "
        f"want {local_access} with allow_local_network_access={local_access}"
    )
