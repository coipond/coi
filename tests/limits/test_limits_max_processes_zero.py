"""
Test that an explicit max_processes = 0 lifts a lower layer's process limit.

Tests that:
1. A user config limit alone reaches the container (control)
2. A trusted config with max_processes = 0 lifts the user config limit
3. A trusted profile with max_processes = 0 lifts the user config limit
4. A parent profile limit alone reaches the container (control)
5. A child project profile with max_processes = 0 is ignored: a project
   profile cannot lift the limit in force
"""

import os

from support.helpers import (
    run_and_show_config,
    write_profile,
    write_trusted_coi_config,
    write_trusted_profile,
)


def _write_user_config(tmp_path, content):
    """Write ~/.coi/config.toml under a fake HOME and return the env to use."""
    fake_home = tmp_path / "fake_home"
    (fake_home / ".coi").mkdir(parents=True)
    (fake_home / ".coi" / "config.toml").write_text(content)
    env = os.environ.copy()
    env["HOME"] = str(fake_home)
    env.pop("COI_CONFIG", None)
    return env


USER_LIMIT_500 = """
[container]
persistent = true

[limits.runtime]
max_processes = 500
"""

PARENT_PROFILE_500 = """
[container]
image = "coi-default"
persistent = true

[limits.runtime]
max_processes = 500
"""

UNLIMITED = """
[limits.runtime]
max_processes = 0
"""


def test_user_config_process_limit_applied(coi_binary, workspace_dir, cleanup_containers, tmp_path):
    """Test that the user config limit alone is set on the container."""
    env = _write_user_config(tmp_path, USER_LIMIT_500)

    config = run_and_show_config(coi_binary, workspace_dir, env)

    assert 'limits.processes: "500"' in config, (
        f"User config process limit should be set. Config: {config}"
    )


def test_trusted_config_zero_lifts_user_process_limit(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """Test that a trusted config's max_processes = 0 lifts the user config limit."""
    env = _write_user_config(tmp_path, USER_LIMIT_500)
    env["COI_CONFIG"] = write_trusted_coi_config(UNLIMITED)["COI_CONFIG"]

    config = run_and_show_config(coi_binary, workspace_dir, env)

    assert "limits.processes" not in config, (
        f"Trusted max_processes = 0 should lift the user limit. Config: {config}"
    )


def test_trusted_profile_zero_lifts_user_process_limit(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """Test that a trusted profile's max_processes = 0 lifts the user config limit."""
    env = _write_user_config(tmp_path, USER_LIMIT_500)
    trusted = write_trusted_profile("unlimited", UNLIMITED)
    env["COI_CONFIG"] = trusted["COI_CONFIG"]

    config = run_and_show_config(coi_binary, workspace_dir, env, ["--profile", "unlimited"])

    assert "limits.processes" not in config, (
        f"Trusted profile max_processes = 0 should lift the user limit. Config: {config}"
    )


def test_parent_profile_process_limit_applied(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """Test that the parent profile limit alone is set on the container."""
    env = _write_user_config(tmp_path, "")
    write_profile(workspace_dir, "parent", PARENT_PROFILE_500)

    config = run_and_show_config(coi_binary, workspace_dir, env, ["--profile", "parent"])

    assert 'limits.processes: "500"' in config, (
        f"Parent profile process limit should be set. Config: {config}"
    )


def test_child_project_profile_zero_is_ignored(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """Test that a child project profile's max_processes = 0 is ignored: a
    project profile cannot lift the limit in force."""
    env = _write_user_config(tmp_path, "")
    write_profile(workspace_dir, "parent", PARENT_PROFILE_500)
    write_profile(workspace_dir, "child", 'inherits = "parent"\n' + UNLIMITED)

    config = run_and_show_config(coi_binary, workspace_dir, env, ["--profile", "child"])

    assert 'limits.processes: "500"' in config, (
        f"Child profile max_processes = 0 should be ignored. Config: {config}"
    )
