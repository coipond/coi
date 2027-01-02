"""
Test for coi container start - refuses to start a stopped container when an
attached Incus profile defeats [security] reduce_kernel_surface.

A profile-pinned key survives an instance-local unset, so a stopped container
whose effective (profile-expanded) surface is wider than the policy cannot be
fixed by coi and must not boot. The pinned key rides on a throwaway profile
attached to just this container, so the shared default profile is never touched.

Tests that:
1. `coi container start` on such a stopped container exits 1 naming the key.
2. The refusal leaves the container stopped (it does not boot).
"""

import os
import subprocess

from support.helpers import (
    calculate_container_name,
    run_incus,
    write_trusted_coi_config,
)


def test_start_refuses_profile_pinned_surface(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that coi container start refuses a profile-defeated stopped container.

    Flow:
    1. Launch a coi container under [security] reduce_kernel_surface = true
    2. Stop it
    3. Attach a throwaway profile pinning security.nesting=true to it
    4. coi container start must refuse naming the key and leave it stopped
    """
    container_name = calculate_container_name(workspace_dir, 1)
    profile = f"coi-test-ks-{os.urandom(4).hex()}"
    env = write_trusted_coi_config("[security]\nreduce_kernel_surface = true\n")

    def coi(*args):
        return subprocess.run(
            [coi_binary, "container", *args],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
        )

    try:
        launched = coi("launch", "coi-default", container_name)
        assert launched.returncode == 0, f"launch should succeed. stderr: {launched.stderr}"

        stopped = coi("stop", container_name)
        assert stopped.returncode == 0, f"stop should succeed. stderr: {stopped.stderr}"

        # A profile pinning a key the hardening needs unset, attached to just
        # this container: its expanded config now carries security.nesting=true,
        # which an instance-local unset cannot override.
        created = run_incus("profile", "create", profile)
        assert created.returncode == 0, f"Failed to create profile: {created.stderr}"
        pinned = run_incus("profile", "set", profile, "security.nesting", "true")
        assert pinned.returncode == 0, f"Failed to pin nesting: {pinned.stderr}"
        attached = run_incus("profile", "add", container_name, profile)
        assert attached.returncode == 0, f"Failed to attach profile: {attached.stderr}"

        started = coi("start", container_name)
        assert started.returncode == 1, (
            f"coi container start must refuse with exit 1; got {started.returncode}.\n"
            f"stdout:\n{started.stdout}\nstderr:\n{started.stderr}"
        )
        assert "kernel-surface policy cannot be enforced" in started.stderr, (
            f"expected the kernel-surface refusal; stderr:\n{started.stderr}"
        )
        assert "security.nesting=true" in started.stderr, (
            f"the refusal must name the pinned key; stderr:\n{started.stderr}"
        )

        running = coi("running", container_name)
        assert running.returncode != 0, "a refused start must leave the container stopped"
    finally:
        run_incus("profile", "remove", container_name, profile)
        run_incus("profile", "delete", profile)
        subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            timeout=60,
        )
