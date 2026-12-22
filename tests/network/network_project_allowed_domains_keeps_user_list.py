"""
A project .coi/config.toml cannot replace the user's allowed_domains (B).

The user's ~/.coi/config.toml allowlists 1.1.1.1:443; the project config sets
allowed_domains = ["9.9.9.9:443"]. coi does not apply a list that
was not approved with `coi trust`, and warns: 1.1.1.1:443 stays reachable and 9.9.9.9:443 does not.

Probes are TCP connects to public IPs on 443 (no DNS needed); the blocked one
is paired with a reachable one from the same container, so a block cannot pass
because the network is down.
"""

from support.project_allowlist import (
    USER_ALLOWLIST,
    can_connect,
    launch_with_user_and_project_config,
)


def test_project_allowed_domains_does_not_replace_user_list(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """B: the project's allowed_domains is ignored; the user's list holds."""
    name, setup = launch_with_user_and_project_config(
        coi_binary,
        workspace_dir,
        tmp_path,
        USER_ALLOWLIST,
        '[network]\nallowed_domains = ["9.9.9.9:443"]\n',
    )
    assert can_connect(coi_binary, name, "1.1.1.1", 443), (
        "the user's allowlisted 1.1.1.1:443 should be reachable"
    )
    assert not can_connect(coi_binary, name, "9.9.9.9", 443), (
        "9.9.9.9:443 came from the project config and must not be reachable"
    )
    assert "ignoring 1 allowed_domains entry" in setup.stderr and "coi trust" in setup.stderr, (
        f"expected the not-approved allowed_domains warning during setup.\n{setup.stderr}"
    )
