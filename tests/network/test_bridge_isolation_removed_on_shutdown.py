"""
Integration test: coi shutdown removes the container's bridge isolation chain
(coi-iso-<name> in the bridge coi table).
"""

import subprocess

from support.foreign_isolation import CONFIGS, bridge_chain, coi_container


def test_bridge_isolation_removed_on_shutdown(coi_binary, workspace_dir, cleanup_containers):
    with coi_container(coi_binary, workspace_dir, CONFIGS["restricted"]) as name:
        assert bridge_chain(name), f"{name} has no bridge isolation chain"
        r = subprocess.run(
            [coi_binary, "shutdown", "--force", name],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert r.returncode == 0, f"coi shutdown failed: {r.stderr}"
        assert not bridge_chain(name), f"bridge isolation chain of {name} left after shutdown"
