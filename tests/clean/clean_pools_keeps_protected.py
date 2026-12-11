"""
Test that `coi clean --pools --force` skips a delete-protected container.

A RUNNING protected container in an unreferenced pool must be left alone
entirely: the protection check happens before the stop, so the container is
neither stopped nor deleted. `clean_pools_removes_unreferenced.py` covers the
unprotected case in the same code path.
"""

import os
import subprocess

import pytest

from support.helpers import (
    create_storage_pool,
    delete_storage_pool,
    incus_status,
    is_incus_permission_error,
    wait_for_incus_status,
)


def test_clean_pools_keeps_protected(coi_binary, workspace_dir):
    """clean --pools --force leaves a protected container in an unreferenced pool running."""
    pool_name = f"coi-test-protectpool-{os.urandom(4).hex()}"
    container_name = "coi-test-protected-container-pp"

    ok, err = create_storage_pool(pool_name)
    if not ok:
        if is_incus_permission_error(err):
            pytest.skip(f"No permission to create storage pool {pool_name}: {err}")
        pytest.fail(f"Failed to create temp pool {pool_name}: {err}")

    try:
        result = subprocess.run(
            ["incus", "init", "images:ubuntu/22.04", container_name, "-s", pool_name],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            pytest.skip(f"Cannot init container in temp pool: {result.stderr}")

        try:
            result = subprocess.run(
                ["incus", "start", container_name],
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert result.returncode == 0, (
                f"Container start should succeed. stderr: {result.stderr}"
            )
            assert wait_for_incus_status(container_name, "RUNNING", timeout=60) == "RUNNING"

            result = subprocess.run(
                [
                    "incus",
                    "config",
                    "set",
                    container_name,
                    "security.protection.delete=true",
                    "user.coi.delete_protection=true",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert result.returncode == 0, (
                f"Setting protection should succeed. stderr: {result.stderr}"
            )

            # The temp pool is referenced by no profile loaded in workspace_dir,
            # so the container is in the clean --pools scope — protection is the
            # only thing that should save it.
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
            )
            assert result.returncode == 0, (
                f"clean --pools --force should succeed. stderr: {result.stderr}"
            )
            assert "delete-protected" in result.stdout, (
                f"clean should report the kept protected container. stdout: {result.stdout}"
            )

            # The point of the design: the skip happens BEFORE the stop, so the
            # container is untouched — still running, still protected.
            assert incus_status(container_name) == "RUNNING", (
                "A RUNNING protected container must not even be stopped by clean --pools"
            )
            result = subprocess.run(
                ["incus", "config", "get", container_name, "security.protection.delete"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert result.stdout.strip() == "true", "The container must still be delete-protected"
        finally:
            # Unprotect first: a protected container survives `delete --force`,
            # and the pool cannot be deleted while it still holds one.
            subprocess.run(
                [
                    "incus",
                    "config",
                    "set",
                    container_name,
                    "security.protection.delete=false",
                    "user.coi.delete_protection=false",
                ],
                capture_output=True,
                timeout=30,
            )
            subprocess.run(
                ["incus", "stop", container_name, "--force"], capture_output=True, timeout=60
            )
            subprocess.run(
                ["incus", "delete", container_name, "--force"], capture_output=True, timeout=60
            )
    finally:
        delete_storage_pool(pool_name)
