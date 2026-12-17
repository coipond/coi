"""
A project .coi/config.toml cannot open a host port through allowed_domains (D).

With the default user config, the project sets mode = "allowlist" and
allowed_domains = ["<bridge gateway>:<port>"]. The project's mode applies, with
the default list (registry.npmjs.org:443 reachable, 9.9.9.9:443 not), but its
entry is not applied (it was not approved with `coi trust`), with a warning: a listener on the host at that port stays
unreachable from the container.
"""

import socket

from support.project_allowlist import (
    can_connect,
    host_gateway,
    host_listener,
    launch_with_user_and_project_config,
)


def test_project_allowlist_cannot_open_a_host_port(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """D: with the default user config, a project's mode = "allowlist" applies
    but its allowed_domains entry naming the bridge gateway and a port does not
    open that host port."""
    gw = host_gateway()
    with socket.socket() as s:
        s.bind((gw, 0))
        port = s.getsockname()[1]
    name, setup = launch_with_user_and_project_config(
        coi_binary,
        workspace_dir,
        tmp_path,
        "",
        f'[network]\nmode = "allowlist"\nallowed_domains = ["{gw}:{port}"]\n',
    )
    # The project's allowlist mode applies, with the default list: a name on
    # that list is reachable (so the network is up), restricted's open
    # internet is not.
    assert can_connect(coi_binary, name, "registry.npmjs.org", 443), (
        "a host on the default allowlist should be reachable"
    )
    assert not can_connect(coi_binary, name, "9.9.9.9", 443), (
        "9.9.9.9:443 is reachable: the container is not in allowlist mode"
    )
    with host_listener(gw, port):
        assert not can_connect(coi_binary, name, gw, port), (
            f"host port {gw}:{port} is open: the project's allowed_domains was honored"
        )
    assert "ignoring 1 allowed_domains entry" in setup.stderr and "coi trust" in setup.stderr, (
        f"expected the not-approved allowed_domains warning during setup.\n{setup.stderr}"
    )
