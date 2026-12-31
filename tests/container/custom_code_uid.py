"""
Test that container user UID/GID is remapped when code_uid differs from image default.

Regression test for GitHub issue #166: When code_uid is set to a non-default value
(e.g., 1001), the container user must be remapped so that /etc/passwd, home directory
ownership, and file permissions all match the configured UID.

Without the fix, the container has:
- "I have no name!" prompt (no user with UID 1001 in /etc/passwd)
- "Permission denied" on /home/code/.bashrc (owned by UID 1000)
- "cannot find name for group ID 1001"

Tests use `coi run` (full session setup → exec → cleanup) to exercise the
remap logic in internal/session/setup.go. code_uid comes from trusted config
($COI_CONFIG): [incus] is honored from trusted scope only.
"""

import subprocess

from support.helpers import write_trusted_coi_config


def test_custom_code_uid_user_remapped(coi_binary, cleanup_containers, workspace_dir):
    """
    With code_uid = 1001, verify `id code` shows uid=1001(code) gid=1001(code).
    """
    env = write_trusted_coi_config("[incus]\ncode_uid = 1001\n")

    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "id", "code"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
        cwd=workspace_dir,
    )

    assert result.returncode == 0, f"Run should succeed. stderr: {result.stderr}"

    combined_output = result.stdout + result.stderr
    assert "uid=1001(code)" in combined_output, (
        f"User 'code' should have UID 1001. Got:\n{combined_output}"
    )
    assert "gid=1001(code)" in combined_output, (
        f"User 'code' should have GID 1001. Got:\n{combined_output}"
    )


def test_custom_code_uid_whoami(coi_binary, cleanup_containers, workspace_dir):
    """
    With code_uid = 1001, verify `whoami` returns 'code' (not 'I have no name!').
    """
    env = write_trusted_coi_config("[incus]\ncode_uid = 1001\n")

    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "whoami"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
        cwd=workspace_dir,
    )

    assert result.returncode == 0, f"Run should succeed. stderr: {result.stderr}"

    combined_output = result.stdout + result.stderr
    assert "code" in combined_output, (
        f"whoami should return 'code', not 'I have no name!'. Got:\n{combined_output}"
    )


def test_custom_code_uid_home_ownership(coi_binary, cleanup_containers, workspace_dir):
    """
    With code_uid = 1001, verify /home/code is owned by UID 1001.
    """
    env = write_trusted_coi_config("[incus]\ncode_uid = 1001\n")

    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "stat", "-c", "%u", "/home/code"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
        cwd=workspace_dir,
    )

    assert result.returncode == 0, f"Run should succeed. stderr: {result.stderr}"

    combined_output = result.stdout + result.stderr
    assert "1001" in combined_output, (
        f"/home/code should be owned by UID 1001. Got:\n{combined_output}"
    )


def test_custom_code_uid_bashrc_readable(coi_binary, cleanup_containers, workspace_dir):
    """
    With code_uid = 1001, verify .bashrc is readable (not 'Permission denied').
    """
    env = write_trusted_coi_config("[incus]\ncode_uid = 1001\n")

    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "cat", "/home/code/.bashrc"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
        cwd=workspace_dir,
    )

    assert result.returncode == 0, f"Run should succeed. stderr: {result.stderr}"

    combined_output = result.stdout + result.stderr
    assert "Permission denied" not in combined_output, (
        f".bashrc should be readable. Got:\n{combined_output}"
    )
