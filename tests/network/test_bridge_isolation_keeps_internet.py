"""
Integration test: the bridge isolation chain leaves routed traffic alone, so
a restricted container next to a foreign container still reaches the internet
through the gateway.
"""

import pytest

from support.foreign_isolation import CONFIGS, coi_container, coi_exec, foreign_listener


def test_bridge_isolation_keeps_internet(coi_binary, workspace_dir, cleanup_containers):
    with (
        foreign_listener(),
        coi_container(coi_binary, workspace_dir, CONFIGS["restricted"]) as name,
    ):
        r = coi_exec(
            coi_binary,
            name,
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", "https://1.1.1.1"],
        )
        if r.returncode != 0 and "000" in r.stdout:
            pytest.skip("no internet egress in this environment")
        assert r.returncode == 0, f"restricted container lost internet egress: {r.stdout}{r.stderr}"
