"""
Integration tests for bridge-NIC hardening (anti-spoofing + port isolation).

Coi's egress rules match the container's source IP in an accept-policy nft chain,
so without NIC anti-spoofing an in-container root could add a second source IP
(or spoof its MAC) and bypass restricted/allowlist filtering. Separately,
same-bridge traffic to sibling containers is L2-switched and never traverses the
firewall, so it needs L2 port isolation. Coi sets security.ipv4_filtering,
security.mac_filtering and security.port_isolation on eth0 before first boot
(container.EnableNICSecurity).
"""

import os
import subprocess
import tempfile
import time

import pytest

from support.foreign_isolation import foreign_listener, incus
from support.helpers import NIC_SECURITY_KEYS, container_device_get, container_ipv4, exec_status


def _start_background_container(coi_binary, workspace_dir, network_mode, config_extra=""):
    """Start a container in background with the given network mode; return its name."""
    config_content = f'\n[network]\nmode = "{network_mode}"\n{config_extra}\n'
    with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
        f.write(config_content)
        config_file = f.name

    env = os.environ.copy()
    env["COI_CONFIG"] = config_file

    result = subprocess.run(
        [coi_binary, "shell", "--workspace", workspace_dir, "--background"],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    assert result.returncode == 0, f"Failed to start container: {result.stderr}"

    container_name = None
    for line in (result.stdout + result.stderr).split("\n"):
        if "Container: " in line:
            container_name = line.split("Container: ")[1].strip()
            break
    assert container_name, (
        f"Could not find container name in output: {result.stdout + result.stderr}"
    )
    return container_name, config_file


def _exec(coi_binary, container_name, argv, timeout=20):
    """Run a command inside the container (coi writes exec output to stderr)."""
    return subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def test_nic_anti_spoof_keys_set_in_restricted_mode(coi_binary, workspace_dir, cleanup_containers):
    """eth0 must have ipv4_filtering, mac_filtering and port_isolation enabled."""
    container_name, config_file = _start_background_container(
        coi_binary, workspace_dir, "restricted"
    )
    try:
        for key in NIC_SECURITY_KEYS:
            value = container_device_get(container_name, "eth0", key)
            assert value == "true", f"eth0 {key} should be 'true', got {value!r}"
    finally:
        os.unlink(config_file)


def test_source_ip_spoofing_blocked_in_restricted_mode(
    coi_binary, workspace_dir, cleanup_containers
):
    """Egress sourced from a non-leased IP must be dropped by NIC anti-spoofing."""
    container_name, config_file = _start_background_container(
        coi_binary, workspace_dir, "restricted"
    )
    try:
        real_ip = container_ipv4(container_name)
        assert real_ip, f"container {container_name} never got an IPv4 address"
        # A last octet the lease cannot already have: .250, or .249 if leased.
        spoof_ip = real_ip.rsplit(".", 1)[0] + (".249" if real_ip.endswith(".250") else ".250")

        # Whether this host has internet egress at all is decided from a
        # foreign container no coi rule touches, so a coi fault that cuts
        # egress cannot hide as a skip.
        with foreign_listener() as (foreign_name, _):
            probe = incus(
                "exec",
                foreign_name,
                "--",
                "curl",
                "-s",
                "-o",
                "/dev/null",
                "--connect-timeout",
                "5",
                "https://1.1.1.1",
                check=False,
                timeout=30,
            )
        if probe.returncode != 0:
            pytest.skip("no internet egress in this environment")

        # Baseline: restricted mode permits public internet from the leased IP.
        base_rc, base_out = exec_status(
            coi_binary,
            container_name,
            "curl -s -o /dev/null --connect-timeout 5 https://1.1.1.1",
        )
        assert base_rc == 0, (
            f"restricted mode lost baseline internet egress (curl rc={base_rc}):\n{base_out}"
        )

        added = _exec(
            coi_binary,
            container_name,
            ["sudo", "ip", "addr", "add", f"{spoof_ip}/24", "dev", "eth0"],
        )
        assert added.returncode == 0, f"could not add a secondary IP: {added.stderr}"

        # Egress bound to the spoofed source is dropped at the bridge port.
        # The baseline curl has just cached the gateway's ARP entry, so the
        # drop here surfaces as a connect timeout (28), not an ARP failure
        # (7) — and never as another reason or an exec that did not run.
        spoof_rc, spoof_out = exec_status(
            coi_binary,
            container_name,
            f"curl -s -o /dev/null --interface {spoof_ip} --connect-timeout 5 https://1.1.1.1",
        )
        assert spoof_rc == 28, (
            f"egress from spoofed source {spoof_ip} did not time out the way a bridge-port "
            f"drop does (curl rc={spoof_rc}):\n{spoof_out}"
        )
    finally:
        os.unlink(config_file)


def test_sibling_container_isolation_in_restricted_mode(
    coi_binary, workspace_dir, cleanup_containers
):
    """A container must not reach a sibling on the same bridge (port isolation)."""
    c1, cfg1 = _start_background_container(coi_binary, workspace_dir, "restricted")
    cfg2 = None
    try:
        c2, cfg2 = _start_background_container(coi_binary, workspace_dir, "restricted")
        # Auto-allocation skips slots held by running containers, so the same
        # name means the second launch did not get its own container.
        assert c2 != c1, "could not start a distinct second container"

        assert container_ipv4(c1), f"container {c1} never got an IPv4 address"
        ip2 = container_ipv4(c2)
        assert ip2, f"sibling container {c2} never got an IPv4 address"

        # Start a listener on the sibling using system Node.js (always present in the image).
        node_js = "require('http').createServer((q,s)=>s.end('ok')).listen(8099,'0.0.0.0')"
        node_server = f'setsid node -e "{node_js}" >/dev/null 2>&1 </dev/null &'
        _exec(coi_binary, c2, ["bash", "-c", node_server])

        # Sanity: the listener must answer on the sibling's own loopback before we
        # can meaningfully assert it is unreachable from the peer; a listener that
        # never comes up is a broken setup, not something to skip on.
        listener_up = False
        for _ in range(12):
            local = _exec(coi_binary, c2, ["curl", "-s", "-m", "2", "http://127.0.0.1:8099"])
            if "ok" in (local.stdout + local.stderr):
                listener_up = True
                break
            time.sleep(0.5)
        assert listener_up, "sibling listener did not come up; cannot test isolation"

        # From c1 the sibling must be unreachable — port isolation drops the
        # frames (ARP included, so the kernel gives up on ARP before -m ends),
        # leaving curl with a connect failure (7) or a timeout (28), never a
        # reply and never an exec that did not run.
        cross_rc, cross_out = exec_status(coi_binary, c1, f"curl -s -m 4 http://{ip2}:8099")
        assert cross_rc in (7, 28), (
            f"container {c1} did not get a drop failure for sibling {c2} at {ip2}:8099 "
            f"(curl rc={cross_rc}):\n{cross_out}"
        )
    finally:
        os.unlink(cfg1)
        if cfg2:
            os.unlink(cfg2)


def test_nic_keys_restored_on_persistent_reuse(coi_binary, workspace_dir, cleanup_containers):
    """A stopped persistent restricted container without the eth0 keys (as one
    created by an older coi) gets them back when coi shell restarts it."""
    container_name, config_file = _start_background_container(
        coi_binary, workspace_dir, "restricted", "\n[container]\npersistent = true\n"
    )
    try:
        stop = subprocess.run(
            [coi_binary, "container", "stop", container_name],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert stop.returncode == 0, f"stop should succeed: {stop.stderr}"
        # Without coi's override, eth0 comes from the profile without the keys.
        removed = subprocess.run(
            ["incus", "config", "device", "remove", container_name, "eth0"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert removed.returncode == 0, f"could not remove the eth0 override: {removed.stderr}"
        assert container_device_get(container_name, "eth0", "security.ipv4_filtering") != "true"

        env = os.environ.copy()
        env["COI_CONFIG"] = config_file
        resumed = subprocess.run(
            [coi_binary, "shell", "--workspace", workspace_dir, "--background"],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
            check=False,
        )
        assert resumed.returncode == 0, f"the reused container should start: {resumed.stderr}"
        assert f"Container: {container_name}" in resumed.stdout + resumed.stderr, (
            f"want the same container reused: {resumed.stdout + resumed.stderr}"
        )
        for key in NIC_SECURITY_KEYS:
            value = container_device_get(container_name, "eth0", key)
            assert value == "true", f"eth0 {key} should be 'true' after reuse, got {value!r}"
    finally:
        os.unlink(config_file)
        subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            timeout=30,
            check=False,
        )
