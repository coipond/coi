"""
Integration test: a route via the gateway delivers nothing into a restricted
coi sibling, whatever the sender's mode, and the hairpin chain is what stops it.

Root in a container can route a sibling's address via the gateway; the host
then routes the packet back out onto the same bridge, past port isolation. The
sibling's replies go back directly and port isolation drops them, so a TCP
connect fails either way: the test sends UDP and checks nothing arrives. Every
coi container gets a chain on the bridge output hook (coi-hp-<name>) that drops
what the host sends onto the bridge with the container's address.
"""

import pytest

from support.siblings import (
    LOCAL_ACCESS_CONFIGS,
    coi_sessions,
    hairpin_packets,
    route_via_gateway,
    udp_received,
    udp_send,
)

ROUTED_CONFIGS = {
    **LOCAL_ACCESS_CONFIGS,
    "restricted-private-open": '[network]\nmode = "restricted"\nblock_private_networks = false\n',
    "open": '[network]\nmode = "open"\n',
    "learn": '[network]\nmode = "learn"\n',
}


@pytest.mark.parametrize("attacker", list(ROUTED_CONFIGS), ids=list(ROUTED_CONFIGS))
def test_sibling_unreachable_via_gateway_route(
    coi_binary, workspace_dir, cleanup_containers, attacker
):
    with coi_sessions(coi_binary, workspace_dir) as s:
        victim, victim_ip = s.victim()
        a = s.start(ROUTED_CONFIGS[attacker])
        before = hairpin_packets(a)
        assert before >= 0, f"{a} has no hairpin chain"

        route_via_gateway(coi_binary, a, victim_ip)
        udp_send(coi_binary, a, victim_ip)
        got = udp_received(coi_binary, victim)
        assert got == 0, (
            f"{got} datagrams from {attacker} container {a} reached sibling {victim_ip} "
            "through the gateway"
        )
        # The datagrams did take the routed path and met the chain: the test
        # checks what it claims to, not a route that silently failed to apply.
        assert hairpin_packets(a) > before, (
            "no packet hit the hairpin chain; the route via the gateway was not taken"
        )
