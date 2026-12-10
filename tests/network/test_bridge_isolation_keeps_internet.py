"""
Integration test: the bridge isolation chain leaves routed traffic alone, so
a restricted container next to a foreign container still reaches the internet
through the gateway.

Whether this environment has internet egress at all is checked from the
foreign container, which no coi rule touches; only then is the restricted
container's egress asserted, so a chain that cut it fails the test instead of
skipping it.
"""

import pytest

from support.foreign_isolation import CONFIGS, coi_container, coi_exec, foreign_listener, incus

PROBE = ["curl", "-s", "-o", "/dev/null", "-m", "10", "https://1.1.1.1"]


def test_bridge_isolation_keeps_internet(coi_binary, workspace_dir, cleanup_containers):
    with foreign_listener() as (foreign_name, _):
        if incus("exec", foreign_name, "--", *PROBE, check=False, timeout=30).returncode != 0:
            pytest.skip("no internet egress in this environment")
        with coi_container(coi_binary, workspace_dir, CONFIGS["restricted"]) as name:
            r = coi_exec(coi_binary, name, PROBE)
            assert r.returncode == 0, (
                f"restricted container lost internet egress: {r.stdout}{r.stderr}"
            )
