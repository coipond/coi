"""
Integration test: a restricted or allowlist coi container and a container coi
did not create, on the same Incus bridge, cannot reach each other in either
direction, also with allow_local_network_access.

Before, port isolation (which only keeps two isolated ports apart) let them
talk directly at L2, a path the ip coi forward chain never sees.
"""

import pytest

from support.foreign_isolation import (
    CONFIGS,
    LISTEN_PORT,
    SERVE,
    bridge_chain,
    coi_container,
    coi_exec,
    foreign_listener,
    incus,
    wait_listening,
)
from support.helpers import container_ipv4, exec_status


@pytest.mark.parametrize("mode", list(CONFIGS), ids=list(CONFIGS))
def test_foreign_container_isolation(coi_binary, workspace_dir, cleanup_containers, mode):
    with (
        foreign_listener() as (foreign_name, foreign_ip),
        coi_container(coi_binary, workspace_dir, CONFIGS[mode]) as name,
    ):
        ip = container_ipv4(name)
        assert ip, f"no IPv4 for {name}"
        assert "drop" in bridge_chain(name), f"{name} has no bridge isolation chain"

        # The bridge isolation chain drops the frames (ARP included, so the
        # kernel gives up on ARP before -m ends), leaving curl with a connect
        # failure (7) or a timeout (28) — never a reply, and never an exec that
        # did not run.
        reached_rc, reached_out = exec_status(
            coi_binary, name, f"curl -s -m 4 http://{foreign_ip}:{LISTEN_PORT}"
        )
        assert reached_rc in (7, 28), (
            f"{mode} container {name} did not get a drop failure for foreign container "
            f"{foreign_ip} (curl rc={reached_rc}):\n{reached_out}"
        )

        coi_exec(coi_binary, name, ["bash", "-c", SERVE])
        wait_listening(lambda argv: coi_exec(coi_binary, name, argv), name)
        back = incus(
            "exec",
            foreign_name,
            "--",
            "curl",
            "-s",
            "-m",
            "4",
            f"http://{ip}:{LISTEN_PORT}",
            check=False,
        )
        assert back.returncode in (7, 28), (
            f"foreign container did not get a drop failure for {mode} container {name} "
            f"at {ip} (curl rc={back.returncode}):\n{back.stdout}{back.stderr}"
        )
