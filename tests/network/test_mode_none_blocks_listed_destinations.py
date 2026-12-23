"""
mode = "none" gives the container no outbound network.

The user's ~/.coi/config.toml sets mode = "none" and lists 1.1.1.1:443 in
allowed_domains: none mode ignores the list, so the address stays blocked.
"""

from support.project_allowlist import can_connect, launch, untrusting_env


def test_mode_none_blocks_listed_destinations(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """mode = "none" ignores allowed_domains: a listed address stays blocked."""
    env = untrusting_env(
        tmp_path,
        '[network]\nmode = "none"\nallowed_domains = ["1.1.1.1:443"]\n',
    )
    name, _ = launch(coi_binary, workspace_dir, env)
    assert not can_connect(coi_binary, name, "1.1.1.1", 443), (
        "1.1.1.1:443 is reachable in none mode, which must ignore allowed_domains"
    )
