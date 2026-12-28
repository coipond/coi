"""
Test for coi shell - a fresh shell refuses to start when an Incus profile
defeats [security] reduce_kernel_surface.

Tests that:
1. `coi shell` with reduce_kernel_surface = true, in an Incus project whose
   new containers get a profile pinning security.nesting=true, exits with an
   error naming the key.
2. The refusal happens before the first boot and leaves no container behind.

The profile rides on a throwaway Incus project (its own profile and profile
list), so the shared default profile is never touched.
"""

import json
import os
import subprocess

import pytest

from support.helpers import is_incus_permission_error, write_trusted_coi_config


def _incus(*args, timeout=120):
    return subprocess.run(["incus", *args], capture_output=True, text=True, timeout=timeout)


def test_shell_refuses_profile_pinned_surface(coi_binary, workspace_dir):
    """
    Test that a fresh coi shell refuses to boot under a defeating profile.

    Flow:
    1. Create a throwaway Incus project sharing the default project's images,
       with a profile pinning security.nesting=true applied to new containers
    2. Run coi shell in that project with [security] reduce_kernel_surface
       = true from trusted config
    3. Verify the refusal names the key, exits 1, and left no container behind
    """
    if _incus("image", "info", "coi-default").returncode != 0:
        pytest.skip("coi-default base image not present")

    project = f"coi-test-ks-{os.urandom(4).hex()}"
    profile = f"{project}-nesting"

    # features.images=false shares the default project's images, so the
    # launch sees coi-default; features.profiles=true (the default) gives the
    # project its own profiles, so the pinned profile is the project's own.
    create = _incus("project", "create", project, "-c", "features.images=false")
    if create.returncode != 0:
        if is_incus_permission_error(create.stderr):
            pytest.skip(f"No permission to create incus project: {create.stderr}")
        pytest.fail(f"Failed to create project {project}: {create.stderr}")

    try:
        prof = _incus("profile", "create", profile, "--project", project)
        assert prof.returncode == 0, f"Failed to create profile {profile}: {prof.stderr}"
        pin = _incus("profile", "set", profile, "security.nesting", "true", "--project", project)
        assert pin.returncode == 0, f"Failed to pin nesting: {pin.stderr}"
        attach = _incus("project", "set", project, f"profiles={profile},default")
        assert attach.returncode == 0, f"Failed to attach profile: {attach.stderr}"

        env = write_trusted_coi_config(
            f'[security]\nreduce_kernel_surface = true\n\n[incus]\nproject = "{project}"\n'
        )
        result = subprocess.run(
            [coi_binary, "shell"],
            capture_output=True,
            text=True,
            timeout=180,
            cwd=workspace_dir,
            env=env,
        )
        assert result.returncode == 1, (
            f"coi shell must refuse with exit 1; got {result.returncode}.\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
        assert "kernel-surface policy cannot be enforced" in result.stderr, (
            f"expected the kernel-surface refusal; stderr:\n{result.stderr}"
        )
        assert "security.nesting=true" in result.stderr, (
            f"the refusal must name the pinned key; stderr:\n{result.stderr}"
        )

        listing = _incus("list", "--project", project, "--format=json")
        assert json.loads(listing.stdout) == [], (
            f"the refusal must leave no container behind: {listing.stdout}"
        )
    finally:
        listing = _incus("list", "--project", project, "--format=json")
        try:
            leftovers = [c["name"] for c in json.loads(listing.stdout)]
        except (json.JSONDecodeError, KeyError):
            leftovers = []
        for name in leftovers:
            _incus("delete", name, "--project", project, "--force")
        _incus("profile", "delete", profile, "--project", project)
        _incus("project", "delete", project)
