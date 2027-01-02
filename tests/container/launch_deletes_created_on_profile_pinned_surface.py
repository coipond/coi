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
import subprocess

from support.helpers import (
    assert_kernel_surface_refusal,
    calculate_container_name,
    create_kernel_surface_refusal_project,
    delete_kernel_surface_refusal_project,
    run_incus,
    write_trusted_coi_config,
)


def test_launch_deletes_created_on_profile_pinned_surface(coi_binary, workspace_dir):
    """
    Test that a refused coi container launch deletes the container it created.

    Flow:
    1. Create a throwaway Incus project whose own default profile pins
       security.nesting=true, which every new container in it gets
    2. Run coi container launch in that project with reduce_kernel_surface = true
    3. Verify the refusal names the key, exits 1, and left no container behind
    """
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: throwaway project pinning the defeating key ===

    project = create_kernel_surface_refusal_project()

    try:
        # === Phase 2: launch in that project under the hardening ===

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

        # === Phase 3: the refusal names the key and leaves no container behind ===

        assert_kernel_surface_refusal(result)
        listing = run_incus("list", "--project", project, "--format=json")
        assert json.loads(listing.stdout) == [], (
            f"a refused launch must leave no container behind: {listing.stdout}"
        )
    finally:
        delete_kernel_surface_refusal_project(project)
