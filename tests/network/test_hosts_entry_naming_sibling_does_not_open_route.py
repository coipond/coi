"""
Integration test: a [[network.hosts]] accept is inserted ahead of the sibling
reject, so it must not accept the routed path to a coi sibling's address.
"""

from support.siblings import LISTEN_PORT, coi_sessions, reaches, route_via_gateway


def test_hosts_entry_naming_sibling_does_not_open_route(
    coi_binary, workspace_dir, cleanup_containers
):
    with coi_sessions(coi_binary, workspace_dir) as s:
        _, victim_ip = s.victim()
        a = s.start(
            '[network]\nmode = "restricted"\n\n'
            f'[[network.hosts]]\nip = "{victim_ip}"\nhostnames = ["sibling.test"]\n'
            f"ports = [{LISTEN_PORT}]\n"
        )
        route_via_gateway(coi_binary, a, victim_ip)
        assert not reaches(coi_binary, a, victim_ip), (
            f"a [[network.hosts]] entry for sibling {victim_ip} opened the route via the gateway"
        )
