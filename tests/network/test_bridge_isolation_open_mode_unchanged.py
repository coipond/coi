"""
Integration test: open mode adds no bridge isolation chain. It opts into
unrestricted networking, so a foreign neighbour on the bridge stays reachable.
"""

from support.foreign_isolation import (
    LISTEN_PORT,
    bridge_chain,
    coi_container,
    coi_exec,
    foreign_listener,
)


def test_bridge_isolation_open_mode_unchanged(coi_binary, workspace_dir, cleanup_containers):
    with (
        foreign_listener() as (_, foreign_ip),
        coi_container(coi_binary, workspace_dir, '[network]\nmode = "open"\n') as name,
    ):
        assert not bridge_chain(name), f"open-mode container {name} got a bridge isolation chain"
        r = coi_exec(
            coi_binary, name, ["curl", "-s", "-m", "4", f"http://{foreign_ip}:{LISTEN_PORT}"]
        )
        assert "ok" in r.stdout + r.stderr, "open mode should still reach a neighbour on the bridge"
