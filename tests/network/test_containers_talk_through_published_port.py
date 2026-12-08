"""
Integration test: the supported way for two coi containers on one bridge to
talk is through the host. The server publishes its port on the gateway address
([[ports.map]] listen = "<gateway>"), and the client reaches it once
`coi hosts add --ports` grants that address and port, and not before. The
server's own address stays unreachable, so the grant opens one port in one
direction, not the sibling.
"""

import os
import subprocess

import pytest

from support.helpers import container_ipv4, free_host_port
from support.siblings import LISTEN_PORT, coi_exec, coi_sessions, gateway, reaches, serve

CLIENT_CONFIGS = {
    "restricted": '[network]\nmode = "restricted"\n',
    "allowlist": '[network]\nmode = "allowlist"\nallowed_domains = ["1.1.1.1:443"]\n',
}


@pytest.mark.parametrize("client_mode", list(CLIENT_CONFIGS), ids=list(CLIENT_CONFIGS))
def test_containers_talk_through_published_port(
    coi_binary, workspace_dir, cleanup_containers, client_mode
):
    with coi_sessions(coi_binary, workspace_dir) as s:
        client = s.start(CLIENT_CONFIGS[client_mode])
        gw = gateway(coi_binary, client)
        port = free_host_port(gw)

        server = s.start(
            '[network]\nmode = "restricted"\n\n'
            f'[[ports.map]]\nname = "api"\ncontainer = {LISTEN_PORT}\nhost = {port}\n'
            f'listen = "{gw}"\n'
        )
        server_ip = container_ipv4(server)
        assert server_ip, f"no IPv4 for {server}"
        serve(lambda argv: coi_exec(coi_binary, server, argv), server)

        assert not reaches(coi_binary, client, gw, port), (
            f"{client_mode} client reached the published port {gw}:{port} before any grant"
        )

        env = os.environ.copy()
        env["COI_CONFIG"] = s.configs[client]
        added = subprocess.run(
            [coi_binary, "hosts", "add", client, gw, "api.local", "--ports", str(port)],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
            check=False,
        )
        assert added.returncode == 0, f"coi hosts add failed: {added.stdout}{added.stderr}"

        assert reaches(coi_binary, client, "api.local", port), (
            f"{client_mode} client did not reach the published port api.local:{port} "
            f"({gw}) after coi hosts add --ports {port}"
        )
        assert not reaches(coi_binary, client, server_ip), (
            f"the grant must not open the sibling itself ({server_ip}:{LISTEN_PORT})"
        )
