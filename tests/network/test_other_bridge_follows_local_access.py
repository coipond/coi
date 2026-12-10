"""
Integration test: a container on ANOTHER Incus bridge is reached by ordinary
routing, which is LAN traffic: reachable with allow_local_network_access,
unreachable without it. The hairpin chain (meta obrname) only covers the
container's own bridge.
"""

import pytest

from support.siblings import RESTRICTED, coi_sessions, other_bridge_listener, reaches


@pytest.mark.parametrize("local_access", [True, False], ids=["local-access", "no-local-access"])
def test_other_bridge_follows_local_access(
    coi_binary, workspace_dir, cleanup_containers, local_access
):
    toml = RESTRICTED + ("allow_local_network_access = true\n" if local_access else "")
    with other_bridge_listener() as listener_ip, coi_sessions(coi_binary, workspace_dir) as s:
        a = s.start(toml)
        reached = reaches(coi_binary, a, listener_ip)
        assert reached == local_access, (
            f"container on another bridge ({listener_ip}) reachable={reached}, "
            f"want {local_access} with allow_local_network_access={local_access}"
        )
