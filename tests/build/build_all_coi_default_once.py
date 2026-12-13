"""
Test for coi build --all - builds coi-default once, not once per profile.

Tests that:
1. A profile that maps to coi-default without its own [container.build] is
   skipped, so coi-default is built once and "already exists" is reported once
"""

import subprocess

import pytest

from support.helpers import write_profile


def test_build_all_builds_coi_default_once(coi_binary, workspace_dir):
    """
    Flow:
    1. Add a project profile with only [network] (maps to coi-default, no build)
    2. `coi build --all` without --force, coi-default already exists
    3. "Image 'coi-default' already exists" appears exactly once
    """
    result = subprocess.run(
        [coi_binary, "image", "exists", "coi-default"],
        capture_output=True,
    )
    if result.returncode != 0:
        pytest.skip("coi base image not found")

    # === Phase 1: a profile that maps to coi-default without its own build ===
    write_profile(workspace_dir, "rust", '[network]\nmode = "restricted"\n')

    # === Phase 2: build --all reports coi-default once ===
    result = subprocess.run(
        [coi_binary, "build", "--all"],
        capture_output=True,
        text=True,
        timeout=600,
        cwd=workspace_dir,
    )
    assert result.returncode == 0, f"coi build --all should succeed. stderr: {result.stderr}"
    count = result.stderr.count("Image 'coi-default' already exists")
    assert count == 1, f"coi-default should be reported once, got {count}. stderr: {result.stderr}"
