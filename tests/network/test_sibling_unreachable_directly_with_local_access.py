"""
Integration test: port isolation keeps a coi sibling unreachable at L2, also
when the sender may reach the local network (allow_local_network_access).
"""

import pytest

from support.siblings import LOCAL_ACCESS_CONFIGS, coi_sessions, reaches


@pytest.mark.parametrize("attacker", list(LOCAL_ACCESS_CONFIGS), ids=list(LOCAL_ACCESS_CONFIGS))
def test_sibling_unreachable_directly_with_local_access(
    coi_binary, workspace_dir, cleanup_containers, attacker
):
    with coi_sessions(coi_binary, workspace_dir) as s:
        _, victim_ip = s.victim()
        a = s.start(LOCAL_ACCESS_CONFIGS[attacker])
        assert not reaches(coi_binary, a, victim_ip), (
            f"{attacker} container {a} reached sibling {victim_ip} directly"
        )
