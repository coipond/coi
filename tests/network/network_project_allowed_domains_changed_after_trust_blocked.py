"""
A project's allowed_domains changed after `coi trust` is blocked again (B-).

The user's ~/.coi/config.toml allowlists 1.1.1.1:443; the project config sets
allowed_domains = ["9.9.9.9:443"] and the user approves it. The project then
adds 8.8.8.8:443. The approval is pinned to the entries, so the whole list
needs approval again: neither project host is reachable, 1.1.1.1:443 is, and
the launch warns.

Probes are TCP connects to public IPs on 443 (no DNS needed); the blocked ones
are paired with a reachable one from the same container, so a block cannot pass
because the network is down.
"""

from support.project_allowlist import (
    USER_ALLOWLIST,
    can_connect,
    coi_trust,
    launch,
    untrusting_env,
    write_project_config,
)


def test_changed_project_allowed_domains_needs_approval_again(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """Adding an entry after the approval blocks the new host and warns."""
    env = untrusting_env(tmp_path, USER_ALLOWLIST)
    write_project_config(workspace_dir, '[network]\nallowed_domains = ["9.9.9.9:443"]\n')
    coi_trust(coi_binary, workspace_dir, env)

    write_project_config(
        workspace_dir, '[network]\nallowed_domains = ["9.9.9.9:443", "8.8.8.8:443"]\n'
    )
    name, setup = launch(coi_binary, workspace_dir, env)
    assert can_connect(coi_binary, name, "1.1.1.1", 443), (
        "the user's allowlisted 1.1.1.1:443 should be reachable"
    )
    assert not can_connect(coi_binary, name, "8.8.8.8", 443), (
        "8.8.8.8:443 was added after the approval and must be blocked"
    )
    assert not can_connect(coi_binary, name, "9.9.9.9", 443), (
        "9.9.9.9:443 belongs to a list that changed and needs approval again"
    )
    assert "ignoring 2 allowed_domains entries" in setup.stderr and "coi trust" in setup.stderr, (
        f"expected the not-approved warning during setup.\n{setup.stderr}"
    )
