"""
Test for coi clean --pools - keeps running and frozen containers.

coi clean never deletes running or frozen containers, whatever the flags:
in an unreferenced storage pool a RUNNING and a FROZEN Coi container are kept
and counted, while a STOPPED one in the same pool is deleted. The protection
path is clean_pools_keeps_protected.py; the plain delete is
clean_pools_removes_unreferenced.py.

Tests that:
1. A temp pool holds one RUNNING, one FROZEN and one STOPPED container
2. coi clean --pools --force succeeds and reports the two kept containers
3. The running one is still RUNNING, the frozen one still FROZEN
4. The stopped one is deleted
"""

import os
import subprocess

import pytest

from support.helpers import (
    container_prefix,
    create_storage_pool,
    delete_storage_pool,
    incus_status,
    is_incus_permission_error,
    wait_for_incus_status,
)


def test_clean_pools_keeps_running(coi_binary, workspace_dir):
    """
    Test that coi clean --pools --force keeps a running and a frozen container
    in an unreferenced pool and deletes only the stopped one.

    Flow:
    1. Create a temp pool and init three containers in it; start one, start and
       pause (freeze) a second, leave the third stopped
    2. coi clean --pools --force from a workspace that references no such pool
    3. The running and the frozen container are untouched and counted as kept;
       the stopped one is gone
    """
    pool_name = f"coi-test-keeprunpool-{os.urandom(4).hex()}"
    run_name = f"{container_prefix()}keeps-running-pr"
    frz_name = f"{container_prefix()}keeps-frozen-pf"
    stp_name = f"{container_prefix()}keeps-stopped-ps"

    ok, err = create_storage_pool(pool_name)
    if not ok:
        if is_incus_permission_error(err):
            pytest.skip(f"No permission to create storage pool {pool_name}: {err}")
        pytest.fail(f"Failed to create temp pool {pool_name}: {err}")

    try:
        # === Phase 1: temp pool, one running, one frozen, one stopped ===
        for name in (run_name, frz_name, stp_name):
            result = subprocess.run(
                ["incus", "init", "images:ubuntu/22.04", name, "-s", pool_name],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if result.returncode != 0:
                pytest.skip(f"Cannot init container in temp pool: {result.stderr}")

        try:
            for name in (run_name, frz_name):
                result = subprocess.run(
                    ["incus", "start", name],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                assert result.returncode == 0, (
                    f"Container start should succeed. stderr: {result.stderr}"
                )
                assert wait_for_incus_status(name, "RUNNING", timeout=60) == "RUNNING"

            result = subprocess.run(
                ["incus", "pause", frz_name],
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert result.returncode == 0, (
                f"Container pause should succeed. stderr: {result.stderr}"
            )
            assert wait_for_incus_status(frz_name, "FROZEN", timeout=60) == "FROZEN"

            # === Phase 2: clean --pools --force ===
            # The temp pool is referenced by no profile loaded in workspace_dir,
            # so all three containers are in the clean --pools scope — being
            # running or frozen is the only thing that should save the first two.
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
            assert "Kept 2 running or frozen container(s)" in result.stdout, (
                f"clean should report the two kept containers. stdout: {result.stdout}"
            )
            assert "in unreferenced pools" in result.stdout, (
                f"clean should count the kept containers in the pools step. stdout: {result.stdout}"
            )

            # === Phase 3: live ones untouched, stopped one deleted ===
            assert incus_status(run_name) == "RUNNING", (
                "A RUNNING container must not be stopped or deleted by clean --pools"
            )
            assert incus_status(frz_name) == "FROZEN", (
                "A FROZEN container must not be thawed or deleted by clean --pools"
            )
            assert incus_status(stp_name) == "", (
                "The stopped container in the unreferenced pool must be deleted"
            )
        finally:
            # Thaw first: a frozen container resists a plain stop.
            subprocess.run(["incus", "resume", frz_name], capture_output=True, timeout=60)
            for name in (run_name, frz_name, stp_name):
                subprocess.run(["incus", "stop", name, "--force"], capture_output=True, timeout=60)
                subprocess.run(
                    ["incus", "delete", name, "--force"], capture_output=True, timeout=60
                )
    finally:
        delete_storage_pool(pool_name)
