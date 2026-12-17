"""
After `coi trust`, a project's allowed_domains is added to the user's (B+).

The user's ~/.coi/config.toml allowlists 1.1.1.1:443; the project config sets
allowed_domains = ["9.9.9.9:443"]. coi trust approves the list, and the
launch that follows reaches both hosts, with no warning. 8.8.8.8:443, on
neither list, stays blocked, so the allowlist is still enforced.

Probes are TCP connects to public IPs on 443 (no DNS needed).
"""

from support.project_allowlist import (
    USER_ALLOWLIST,
    can_connect,
    coi_trust,
    launch,
    untrusting_env,
    write_project_config,
)


def test_trusted_project_allowed_domains_added_to_users_list(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """The approved project list is added to the user's list, not replacing it."""
    env = untrusting_env(tmp_path, USER_ALLOWLIST)
    write_project_config(workspace_dir, '[network]\nallowed_domains = ["9.9.9.9:443"]\n')

    trust = coi_trust(coi_binary, workspace_dir, env)
    assert '"9.9.9.9:443"' in trust.stderr, f"coi trust should show the entries.\n{trust.stderr}"

    name, setup = launch(coi_binary, workspace_dir, env)
    assert can_connect(coi_binary, name, "1.1.1.1", 443), (
        "the user's allowlisted 1.1.1.1:443 should still be reachable"
    )
    assert can_connect(coi_binary, name, "9.9.9.9", 443), (
        "the approved project's 9.9.9.9:443 should be reachable"
    )
    assert not can_connect(coi_binary, name, "8.8.8.8", 443), (
        "8.8.8.8:443 is on neither list and must stay blocked"
    )
    assert "allowed_domains entr" not in setup.stderr, (
        f"an approved list must not warn.\n{setup.stderr}"
    )
