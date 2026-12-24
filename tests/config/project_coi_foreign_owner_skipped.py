"""
Test for coi profile list and coi shell - a project .coi owned by another
user is not loaded and warns.

A project .coi owned by neither the current user nor root must not load:
another user's config in a shared directory cannot apply settings, profiles,
or aliases. coi prints one warning naming the path and the owner.

Tests that:
1. With .coi owned by nobody: the config is not applied, the profile is not
   listed, the alias does not resolve, and one warning names the path and
   the owner
2. With .coi owned by the current user: all three load, no warning
3. With .coi owned by root: all three load, no warning
"""

import json
import os
import subprocess
from pathlib import Path

import pytest

from support.helpers import sudo_ok, sudo_run

CONFIG_TOML = '[container]\nimage = "coi-ownertest-image"\nalias = "ownertestalias"\n'
PROFILE_TOML = '[container]\nimage = "coi-ownertest-profile"\n'
SKIP_WARNING = "not loaded: it belongs to"
FOREIGN_WARNING = SKIP_WARNING + " nobody"


def _run(coi_binary, args, workspace, home, timeout=60):
    """Run coi with a temp HOME, so the host ~/.coi cannot affect the result."""
    env = {**os.environ, "HOME": str(home), "COI_USE_DUMMY": "1"}
    env.pop("COI_CONFIG", None)
    return subprocess.run(
        [coi_binary, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=workspace,
        env=env,
    )


def _registry_path(home):
    return Path(home) / ".coi" / "aliases.json"


def _registry(home):
    path = _registry_path(home)
    if not path.exists():
        return {}
    return json.loads(path.read_text())


def test_project_coi_foreign_owner_skipped(coi_binary, workspace_dir, tmp_path):
    """
    Test that a foreign-owned project .coi is not loaded and warns once.

    Flow:
    1. Create .coi with a config.toml (image + alias) and a profile
    2. chown .coi to nobody: profile list warns once and applies nothing;
       coi shell <alias> fails "not found" and registers nothing
    3. chown .coi back: profile list applies the config and lists the
       profile; coi shell <alias> resolves the alias; no warning
    4. chown .coi to root: profile list applies the config and lists the
       profile; coi shell <alias> resolves the alias; no warning
    """
    if not sudo_ok("true"):
        pytest.skip("needs passwordless sudo to chown .coi to another user")

    home = tmp_path / "home"
    home.mkdir()
    coi_dir = Path(workspace_dir) / ".coi"
    profile_dir = coi_dir / "profiles" / "ownertestprofile"
    profile_dir.mkdir(parents=True)
    (coi_dir / "config.toml").write_text(CONFIG_TOML)
    (profile_dir / "config.toml").write_text(PROFILE_TOML)
    real_workspace = os.path.realpath(workspace_dir)

    try:
        # === Phase 1: foreign owner — nothing loads, one warning ===
        sudo_run("chown", "nobody", str(coi_dir))

        result = _run(coi_binary, ["profile", "list"], workspace_dir, home)
        output = result.stdout + result.stderr
        assert result.returncode == 0, f"profile list should succeed. stderr: {result.stderr}"
        assert output.count(FOREIGN_WARNING) == 1, (
            f"Exactly one warning naming the owner expected. Got:\n{output}"
        )
        assert os.path.realpath(str(coi_dir)) in output, (
            f"The warning should name the path. Got:\n{output}"
        )
        assert "coi-ownertest-image" not in output, (
            f"The foreign config must not apply. Got:\n{output}"
        )
        assert "ownertestprofile" not in output, (
            f"The foreign profile must not be listed. Got:\n{output}"
        )

        result = _run(coi_binary, ["shell", "ownertestalias"], workspace_dir, home)
        output = result.stdout + result.stderr
        assert result.returncode != 0, f"coi shell should fail on the foreign alias:\n{output}"
        assert 'alias "ownertestalias" not found' in output, (
            f"The foreign alias must not resolve. Got:\n{output}"
        )
        assert output.count(FOREIGN_WARNING) == 1, f"Exactly one warning expected. Got:\n{output}"
        assert "ownertestalias" not in _registry(home), "The foreign alias must not be registered"

        # === Phase 2: user owner — everything loads, no warning ===
        sudo_run("chown", f"{os.getuid()}:{os.getgid()}", str(coi_dir))

        result = _run(coi_binary, ["profile", "list"], workspace_dir, home)
        output = result.stdout + result.stderr
        assert result.returncode == 0, f"profile list should succeed. stderr: {result.stderr}"
        assert SKIP_WARNING not in output, f"No warning expected. Got:\n{output}"
        assert "coi-ownertest-image" in output, (
            f"The user-owned config should apply. Got:\n{output}"
        )
        assert "ownertestprofile" in output, (
            f"The user-owned profile should be listed. Got:\n{output}"
        )

        # resolve-workspace auto-registers the alias before the launch can
        # reach the image check (the marker image exists nowhere), so the
        # registry proves the alias loaded without a container being created.
        result = _run(coi_binary, ["shell", "ownertestalias"], workspace_dir, home)
        output = result.stdout + result.stderr
        assert 'alias "ownertestalias" not found' not in output, (
            f"The user-owned alias should resolve. Got:\n{output}"
        )
        assert SKIP_WARNING not in output, f"No warning expected. Got:\n{output}"
        registry = _registry(home)
        assert registry.get("ownertestalias", {}).get("workspace") == real_workspace, (
            f"The resolved alias should be registered. Got:\n{registry}"
        )

        # === Phase 3: root owner — everything loads, no warning ===
        sudo_run("chown", "root", str(coi_dir))

        result = _run(coi_binary, ["profile", "list"], workspace_dir, home)
        output = result.stdout + result.stderr
        assert result.returncode == 0, f"profile list should succeed. stderr: {result.stderr}"
        assert SKIP_WARNING not in output, f"No warning expected. Got:\n{output}"
        assert "coi-ownertest-image" in output, (
            f"The root-owned config should apply. Got:\n{output}"
        )
        assert "ownertestprofile" in output, (
            f"The root-owned profile should be listed. Got:\n{output}"
        )

        # Phase 2 registered the alias, so the registry must be cleared first:
        # only then does the lookup have to come from the root-owned .coi.
        _registry_path(home).unlink(missing_ok=True)
        result = _run(coi_binary, ["shell", "ownertestalias"], workspace_dir, home)
        output = result.stdout + result.stderr
        assert 'alias "ownertestalias" not found' not in output, (
            f"The root-owned alias should resolve. Got:\n{output}"
        )
        assert SKIP_WARNING not in output, f"No warning expected. Got:\n{output}"
        registry = _registry(home)
        assert registry.get("ownertestalias", {}).get("workspace") == real_workspace, (
            f"The resolved alias should be registered. Got:\n{registry}"
        )
    finally:
        # Restore ownership so pytest can delete the workspace after a failure.
        sudo_run("chown", f"{os.getuid()}:{os.getgid()}", str(coi_dir), check=False)
