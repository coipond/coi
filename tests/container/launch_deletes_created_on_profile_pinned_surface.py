"""
Test for coi container launch - removes the container it created when an
attached Incus profile defeats [security] reduce_kernel_surface.

The launch runs the same kernel-surface check the other start paths run, after
`incus init` created the instance and before it boots. A refused launch must not
leave a stopped container behind for a later start to boot unhardened, as `coi
run` and a fresh `coi shell` already remove theirs.

The pinned key rides on a throwaway Incus project's own default profile, so every
new container in it gets it and the shared default profile is never touched.

Tests that:
1. `coi container launch` under a defeating profile exits 1 naming the key.
2. The refusal leaves no container behind in the project.
"""

import json
import os
import subprocess

import pytest

from support.helpers import (
    calculate_container_name,
    is_incus_permission_error,
    run_incus,
    write_trusted_coi_config,
)


def test_launch_deletes_created_on_profile_pinned_surface(coi_binary, workspace_dir):
    """
    Test that a refused coi container launch deletes the container it created.

    Flow:
    1. Create a throwaway Incus project sharing the default project's images
       and pin security.nesting=true on that project's own default profile
    2. Run coi container launch in that project with reduce_kernel_surface = true
    3. Verify the refusal names the key, exits 1, and left no container behind
    """
    if run_incus("image", "info", "coi-default").returncode != 0:
        pytest.skip("coi-default base image not present")

    container_name = calculate_container_name(workspace_dir, 1)
    project = f"coi-test-ks-{os.urandom(4).hex()}"

    # features.images=false shares the default project's images, so the launch
    # sees coi-default; features.profiles=true (the default) gives the project
    # its own default profile, and that is where the key is pinned.
    create = run_incus("project", "create", project, "-c", "features.images=false")
    if create.returncode != 0:
        if is_incus_permission_error(create.stderr):
            pytest.skip(f"No permission to create incus project: {create.stderr}")
        pytest.fail(f"Failed to create project {project}: {create.stderr}")

    try:
        pin = run_incus(
            "profile", "set", "default", "security.nesting", "true", "--project", project
        )
        assert pin.returncode == 0, f"Failed to pin nesting: {pin.stderr}"

        # That profile starts with no devices, and Incus picks a pool by itself
        # only when the host has exactly one, so give it the host's root disk.
        pool = run_incus(
            "profile", "device", "get", "default", "root", "pool", "--project", project
        ).stdout.strip()
        if pool:
            disk = run_incus(
                "profile",
                "device",
                "add",
                "default",
                "root",
                "disk",
                "path=/",
                f"pool={pool}",
                "--project",
                project,
            )
            assert disk.returncode == 0, f"Failed to add a root disk: {disk.stderr}"

        env = write_trusted_coi_config(
            f'[security]\nreduce_kernel_surface = true\n\n[incus]\nproject = "{project}"\n'
        )
        result = subprocess.run(
            [coi_binary, "container", "launch", "coi-default", container_name],
            capture_output=True,
            text=True,
            timeout=180,
            cwd=workspace_dir,
            env=env,
        )
        assert result.returncode == 1, (
            f"coi container launch must refuse with exit 1; got {result.returncode}.\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
        assert "kernel-surface policy cannot be enforced" in result.stderr, (
            f"expected the kernel-surface refusal; stderr:\n{result.stderr}"
        )
        assert "security.nesting=true" in result.stderr, (
            f"the refusal must name the pinned key; stderr:\n{result.stderr}"
        )

        listing = run_incus("list", "--project", project, "--format=json")
        assert json.loads(listing.stdout) == [], (
            f"a refused launch must leave no container behind: {listing.stdout}"
        )
    finally:
        listing = run_incus("list", "--project", project, "--format=json")
        try:
            leftovers = [c["name"] for c in json.loads(listing.stdout)]
        except (json.JSONDecodeError, KeyError):
            leftovers = []
        for name in leftovers:
            run_incus("delete", name, "--project", project, "--force")
        run_incus("project", "delete", project)
