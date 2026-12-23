"""
A project .coi/config.toml cannot turn the user's allowlist into restricted (E).

The user's ~/.coi/config.toml allowlists 1.1.1.1:443; the project config sets
mode = "restricted", which would reach every public host. coi ignores it with a
warning: 1.1.1.1:443 stays reachable and 9.9.9.9:443 does not.

Probes are TCP connects to public IPs on 443 (no DNS needed); the blocked one
is paired with a reachable one from the same container, so a block cannot pass
because the network is down.
"""

from support.project_allowlist import (
    USER_ALLOWLIST,
    can_connect,
    launch_with_user_and_project_config,
)


def test_project_restricted_does_not_replace_user_allowlist(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """E: the project's mode = "restricted" does not turn the allowlist into
    restricted, which would reach every public host."""
    name, setup = launch_with_user_and_project_config(
        coi_binary,
        workspace_dir,
        tmp_path,
        USER_ALLOWLIST,
        '[network]\nmode = "restricted"\n',
    )
    assert can_connect(coi_binary, name, "1.1.1.1", 443), (
        "the user's allowlisted 1.1.1.1:443 should be reachable"
    )
    assert not can_connect(coi_binary, name, "9.9.9.9", 443), (
        "9.9.9.9:443 is reachable: the project's restricted mode replaced the allowlist"
    )
    assert "ignoring 'network.mode=restricted' in project config" in setup.stderr, (
        f"expected the restricted-mode warning during setup.\n{setup.stderr}"
    )
