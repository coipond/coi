"""
`coi hosts add` is refused on a container in network mode "none".

none mode ignores [[network.hosts]] at launch; adding a host at runtime would
open what the mode blocks. The refusal must come from the container's firewall
(the none-mode marker set), so the caller's config says "allowlist" here: a
stale config must not open a host in a none container.
"""

import subprocess

from support.helpers import (
    container_ipv4,
    forward_accept_rules,
    start_background_shell,
    wait_for_firewall_rules,
    write_trusted_coi_config,
)

LAN_IP = "192.168.208.21"


def test_hosts_add_refused_in_none_mode(coi_binary, workspace_dir, cleanup_containers):
    """`coi hosts add` fails on a none container and installs no accept."""
    launch_env = write_trusted_coi_config('[network]\nmode = "none"\n')
    name, _ = start_background_shell(coi_binary, workspace_dir, launch_env, timeout=90)
    assert wait_for_firewall_rules(name), f"firewall rules for {name} did not appear in time"
    ip = container_ipv4(name)
    assert ip, f"{name} has no IPv4 address"

    caller_env = write_trusted_coi_config(
        '[network]\nmode = "allowlist"\nallowed_domains = ["1.1.1.1/32"]\n'
    )
    added = subprocess.run(
        [coi_binary, "hosts", "add", name, LAN_IP, "svc.lan", "--ports", "443"],
        capture_output=True,
        text=True,
        timeout=60,
        env=caller_env,
    )
    assert added.returncode != 0, (
        f"coi hosts add should fail in none mode.\n{added.stdout}\n{added.stderr}"
    )
    assert 'network mode "none"' in added.stderr, f"expected the none-mode refusal.\n{added.stderr}"
    assert not forward_accept_rules(ip, LAN_IP), (
        f"a refused hosts add installed an accept to {LAN_IP} for {ip}"
    )
