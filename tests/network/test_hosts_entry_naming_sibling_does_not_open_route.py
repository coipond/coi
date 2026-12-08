"""
Integration test: a [[network.hosts]] entry naming a coi sibling's address
opens a forward-chain accept for it, but the hairpin chain on the bridge
output hook still drops the routed path to the sibling.
"""

from support.siblings import (
    LISTEN_PORT,
    UDP_PORT,
    coi_sessions,
    route_via_gateway,
    udp_received,
    udp_send,
)


def test_hosts_entry_naming_sibling_does_not_open_route(
    coi_binary, workspace_dir, cleanup_containers
):
    with coi_sessions(coi_binary, workspace_dir) as s:
        victim, victim_ip = s.victim()
        a = s.start(
            '[network]\nmode = "restricted"\n\n'
            f'[[network.hosts]]\nip = "{victim_ip}"\nhostnames = ["sibling.test"]\n'
            f"ports = [{LISTEN_PORT}, {UDP_PORT}]\n"
        )
        route_via_gateway(coi_binary, a, victim_ip)
        udp_send(coi_binary, a, victim_ip)
        got = udp_received(coi_binary, victim)
        assert got == 0, (
            f"a [[network.hosts]] entry for sibling {victim_ip} let {got} datagrams "
            "through the gateway"
        )
