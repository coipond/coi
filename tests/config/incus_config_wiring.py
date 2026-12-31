"""
Test that incus config values from trusted config are wired into command execution.

Regression test for: hardcoded constants in the container package ignoring
user-configured incus.code_uid, incus.code_user, incus.group, and incus.project.

Tests that:
1. Custom code_uid from trusted config ($COI_CONFIG) is used when executing commands in containers
2. Default code_uid (1000) is used when no config override is present
"""

import subprocess

from support.helpers import write_trusted_coi_config


def test_custom_code_uid_from_config(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that incus.code_uid from trusted config is applied to container exec.

    Flow:
    1. Write code_uid = 1001 to a trusted config ($COI_CONFIG)
    2. Run coi run "id -u"
    3. Verify UID is 1001 (not the default 1000)
    """
    env = write_trusted_coi_config("[incus]\ncode_uid = 1001\n")

    # Run from workspace_dir so config.Load() finds the workspace too
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "id", "-u"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
        cwd=workspace_dir,
    )

    assert result.returncode == 0, f"Run should succeed. stderr: {result.stderr}"

    combined_output = result.stdout + result.stderr
    assert "1001" in combined_output, (
        f"Should run with UID 1001 from config. Got:\n{combined_output}"
    )


def test_default_code_uid_without_config(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that default code_uid (1000) is used when no config override is present.

    Flow:
    1. Run coi run "id -u" without any .coi/config.toml
    2. Verify UID is 1000 (the default)
    """
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "id", "-u"],
        capture_output=True,
        text=True,
        timeout=180,
    )

    assert result.returncode == 0, f"Run should succeed. stderr: {result.stderr}"

    combined_output = result.stdout + result.stderr
    assert "1000" in combined_output, f"Should run with default UID 1000. Got:\n{combined_output}"
