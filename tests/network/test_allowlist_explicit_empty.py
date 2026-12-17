"""
Allowlist mode accepts an explicit allowed_domains = [], and mode = "none" opens nothing.

The user's ~/.coi/config.toml sets mode = "allowlist" with an empty list: setup
succeeds (it used to fail with "allowlist mode requires at least one allowed
domain") and the container reaches no public address.
"""

from support.project_allowlist import can_connect, launch, untrusting_env

EMPTY_ALLOWLIST = '[network]\nmode = "allowlist"\nallowed_domains = []\n'


def test_allowlist_explicit_empty_list(coi_binary, workspace_dir, cleanup_containers, tmp_path):
    """An explicit empty allowlist starts and blocks all outbound traffic."""
    env = untrusting_env(tmp_path, EMPTY_ALLOWLIST)
    name, setup = launch(coi_binary, workspace_dir, env)
    assert "allowlist mode requires" not in setup.stderr, (
        f"allowlist setup refused the empty list.\n{setup.stderr}"
    )
    for host in ("1.1.1.1", "9.9.9.9"):
        assert not can_connect(coi_binary, name, host, 443), (
            f"{host}:443 is reachable with allowed_domains = []"
        )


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
