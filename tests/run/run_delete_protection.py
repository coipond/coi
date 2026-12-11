"""
Test for [container] delete_protection - launching through config.

The other delete-protection tests set the keys with `incus config set`; this
one covers the feature itself: a launch configured with
[container] delete_protection = true.

Tests that:
1. coi run with delete_protection = true sets both keys on the container
2. The implied persistence keeps the container (stopped) after the run
3. Reuse with delete_protection removed notes the override, never clears it
4. Incus itself refuses `incus delete --force`
5. coi container unprotect then coi shutdown deletes it
"""

import subprocess

from support.helpers import (
    calculate_container_name,
    incus_status,
    wait_for_incus_status,
    wait_for_specific_container_deletion,
    write_trusted_coi_config,
)


def _incus_config_get(container_name, key):
    result = subprocess.run(
        ["incus", "config", "get", container_name, key],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.stdout.strip()


def test_run_delete_protection(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that [container] delete_protection marks the launched container.

    Flow:
    1. coi run with delete_protection = true in trusted config
    2. Both protection keys and the implied persistence key are set, and the
       container survives the run
    3. A reuse run without delete_protection notes the override and keeps keys
    4. incus delete --force is refused by Incus
    5. unprotect, then coi shutdown deletes it
    """
    env = write_trusted_coi_config('[container]\ndelete_protection = true\nimage = "coi-default"\n')

    # === Phase 1: the launch marks both keys and implies persistence ===
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--slot", "1", "true"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    assert result.returncode == 0, f"coi run should succeed. stderr: {result.stderr}"

    container_name = calculate_container_name(workspace_dir, 1)
    # A persistent run stops its container when the command exits
    # (endRunContainer): protection keeps it from being deleted, so it
    # survives STOPPED, not running.
    assert wait_for_incus_status(container_name, "STOPPED", timeout=60) == "STOPPED", (
        "delete_protection implies persistent: the container must survive the run (stopped)"
    )
    for key in (
        "security.protection.delete",
        "user.coi.delete_protection",
        "user.coi.persistent",
    ):
        assert _incus_config_get(container_name, key) == "true", (
            f"{key} must be true on a delete-protected launch"
        )

    # === Phase 1b: reuse with delete_protection removed from config: the
    # keys are NOT silently cleared — the run notes the override instead ===
    env2 = write_trusted_coi_config('[container]\npersistent = true\nimage = "coi-default"\n')
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--slot", "1", "true"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env2,
    )
    assert result.returncode == 0, f"reuse run should succeed. stderr: {result.stderr}"
    combined = result.stdout + result.stderr
    assert "is delete-protected; config changes never remove it" in combined, (
        f"reuse must note the protection override. output:\n{combined}"
    )
    assert _incus_config_get(container_name, "security.protection.delete") == "true", (
        "the reuse must have kept the protection keys"
    )

    # === Phase 2: Incus refuses the delete itself, even with --force ===
    result = subprocess.run(
        ["incus", "delete", "--force", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode != 0, f"incus delete --force must be refused. stdout: {result.stdout}"
    assert incus_status(container_name) != "", "the container must still exist"

    # === Phase 3: unprotect, then coi shutdown deletes it ===
    result = subprocess.run(
        [coi_binary, "container", "unprotect", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"unprotect should succeed. stderr: {result.stderr}"

    result = subprocess.run(
        [coi_binary, "shutdown", "--force", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, (
        f"shutdown after unprotect should succeed. stderr: {result.stderr}"
    )
    assert wait_for_specific_container_deletion(container_name, timeout=60), (
        "The container should be gone after unprotect + shutdown"
    )
