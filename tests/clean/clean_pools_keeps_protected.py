"""
Test for coi clean --pools - keeps a delete-protected and a running container.

A STOPPED protected container in an unreferenced pool must be left alone
entirely: the protection check happens before any delete. A RUNNING container
must be left alone too: coi clean never stops or deletes running containers,
whatever the flags. clean_pools_removes_unreferenced.py covers the unprotected
stopped case in the same code path.

Tests that:
1. A stopped container in an unreferenced pool is protected with coi container protect
2. A RUNNING unprotected container is set up in the same pool
3. coi clean --pools --force succeeds and reports both kept containers
4. The protected container is untouched: still STOPPED, still protected
5. The running container is untouched: still RUNNING
"""

import os
import subprocess

import pytest

from support.helpers import (
    container_config_get,
    container_prefix,
    create_storage_pool,
    delete_storage_pool,
    incus_status,
    is_incus_permission_error,
    wait_for_incus_status,
    write_trusted_coi_config,
)


def test_clean_pools_keeps_protected(coi_binary, workspace_dir):
    """
    Test that coi clean --pools --force leaves a protected stopped container
    and a running container alone.

    Flow:
    1. Create a temp pool, init a container in it and protect it while stopped,
       init and start a second unprotected container in the same pool
    2. coi clean --pools --force from a workspace that references no such pool
    3. Both containers are still there: the protected one STOPPED and protected,
       the running one RUNNING
    """
    pool_name = f"coi-test-protectpool-{os.urandom(4).hex()}"
    container_name = f"{container_prefix()}protected-container-pp"
    running_name = f"{container_prefix()}running-container-pr"

    ok, err = create_storage_pool(pool_name)
    if not ok:
        if is_incus_permission_error(err):
            pytest.skip(f"No permission to create storage pool {pool_name}: {err}")
        pytest.fail(f"Failed to create temp pool {pool_name}: {err}")

    try:
        # === Phase 1: temp pool, stopped protected container, running one ===
        result = subprocess.run(
            ["incus", "init", "images:ubuntu/22.04", container_name, "-s", pool_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            pytest.skip(f"Cannot init container in temp pool: {result.stderr}")

        result = subprocess.run(
            ["incus", "init", "images:ubuntu/22.04", running_name, "-s", pool_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            pytest.skip(f"Cannot init container in temp pool: {result.stderr}")

        try:
            # Protect the stopped container: a RUNNING one would be kept as
            # running, not as protected, so protecting it while stopped is the
            # only way to exercise the protection path.
            result = subprocess.run(
                [coi_binary, "container", "protect", container_name],
                capture_output=True,
                text=True,
                timeout=60,
            )
            assert result.returncode == 0, f"protect should succeed. stderr: {result.stderr}"

            result = subprocess.run(
                ["incus", "start", running_name],
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert result.returncode == 0, (
                f"Container start should succeed. stderr: {result.stderr}"
            )
            assert wait_for_incus_status(running_name, "RUNNING", timeout=60) == "RUNNING"

            # === Phase 2: clean --pools --force ===
            # The temp pool is referenced by no profile loaded in workspace_dir,
            # so both containers are in the clean --pools scope — protection and
            # being running are the only things that should save them.
            # stopped_older_than keeps the default stopped step (which runs
            # first) away from the fresh containers: only the pools step's own
            # lines can then report the kept protected one.
            clean_env = write_trusted_coi_config('[clean]\nstopped_older_than = "7d"\n')
            result = subprocess.run(
                [
                    coi_binary,
                    "clean",
                    "--pools",
                    "--force",
                    "--workspace",
                    workspace_dir,
                ],
                capture_output=True,
                text=True,
                timeout=120,
                cwd=workspace_dir,
                env=clean_env,
            )
            assert result.returncode == 0, (
                f"clean --pools --force should succeed. stderr: {result.stderr}"
            )
            pools_out = result.stdout.split("Scanning storage pools", 1)[1]
            assert "delete-protected" in pools_out, (
                f"the pools step should report the kept protected container. stdout: {result.stdout}"
            )
            assert "running or frozen" in pools_out, (
                f"the pools step should report the kept running container. stdout: {result.stdout}"
            )

            # === Phase 3: both containers are untouched ===
            assert incus_status(container_name) == "STOPPED", (
                "A protected stopped container must not be deleted by clean --pools"
            )
            assert container_config_get(container_name, "security.protection.delete") == "true", (
                "The container must still be delete-protected"
            )
            assert incus_status(running_name) == "RUNNING", (
                "A RUNNING container must not even be stopped by clean --pools"
            )
        finally:
            # Unprotect first: a protected container survives `delete --force`,
            # and the pool cannot be deleted while it still holds one.
            subprocess.run(
                [coi_binary, "container", "unprotect", container_name],
                capture_output=True,
                timeout=60,
            )
            subprocess.run(
                ["incus", "stop", running_name, "--force"], capture_output=True, timeout=60
            )
            subprocess.run(
                ["incus", "delete", container_name, "--force"], capture_output=True, timeout=60
            )
            subprocess.run(
                ["incus", "delete", running_name, "--force"], capture_output=True, timeout=60
            )
    finally:
        delete_storage_pool(pool_name)
