"""
Integration test: a route via the gateway does not reach a restricted coi
sibling, whatever the sender's mode, and the sibling reject is what stops it.

Root in a container can route a sibling's address via the gateway; the host
then routes the packet back out onto the same bridge, past port isolation. The
forward chain accepted it whenever the sender's rules accept the bridge subnet
(allow_local_network_access, block_private_networks = false, open and learn
mode), and the receiver's replies passed on the shared conntrack accept.
"""

import pytest

from support.helpers import container_ipv4, count_forward_rules, forward_rule_packets
from support.siblings import LOCAL_ACCESS_CONFIGS, coi_sessions, reaches, route_via_gateway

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
        _, victim_ip = s.victim()
        a = s.start(ROUTED_CONFIGS[attacker])
        a_ip = container_ipv4(a)
        assert a_ip, f"no IPv4 for {a}"

        route_via_gateway(coi_binary, a, victim_ip)
        assert count_forward_rules(a_ip, "oifname") == 2, (
            f"{a} should carry the sibling reject (TCP reset + reject)"
        )
        assert not reaches(coi_binary, a, victim_ip), (
            f"{attacker} container {a} reached sibling {victim_ip} through the gateway"
        )
        # The packet did take the routed path and met the reject: the test
        # checks what it claims to, not a route that silently failed to apply.
        assert forward_rule_packets(a_ip, "oifname") > 0, (
            "no packet hit the sibling reject; the route via the gateway was not taken"
        )
