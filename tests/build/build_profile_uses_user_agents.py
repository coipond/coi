"""
Test for coi build --profile - builds coi-default from the resolved config.

Tests that:
1. A profile without its own [container.build] inherits the top-level agents, so
   building it does not warn about omitting the configured tool
"""

import subprocess

import pytest

from support.helpers import write_profile, write_trusted_coi_config


def test_build_profile_uses_user_agents(coi_binary, workspace_dir):
    """
    Flow:
    1. Trusted config sets [tool] name = codex and [container.build] agents with codex
    2. A project profile with only [network] (no [container.build])
    3. `coi build --profile rust` (coi-default exists, so the build is skipped)
    4. No "building the image without your configured tool" warning
    """
    result = subprocess.run(
        [coi_binary, "image", "exists", "coi-default"],
        capture_output=True,
    )
    if result.returncode != 0:
        pytest.skip("coi base image not found")

    # === Phase 1: top-level agents include codex; the profile sets no build ===
    env = write_trusted_coi_config(
        '[tool]\nname = "codex"\n\n[container.build]\nagents = ["claude", "codex"]\n'
    )
    write_profile(workspace_dir, "rust", '[network]\nmode = "restricted"\n')

    # === Phase 2: building the profile inherits the agents, no tool warning ===
    result = subprocess.run(
        [coi_binary, "build", "--profile", "rust"],
        capture_output=True,
        text=True,
        timeout=600,
        cwd=workspace_dir,
        env=env,
    )
    assert result.returncode == 0, (
        f"coi build --profile rust should succeed. stderr: {result.stderr}"
    )
    assert "building the image without your configured tool" not in result.stderr, (
        f"coi-default should inherit the top-level agents including codex. stderr: {result.stderr}"
    )
