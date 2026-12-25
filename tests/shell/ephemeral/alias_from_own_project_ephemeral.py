"""
Test for coi shell - `coi shell <alias>` run from inside the alias's own project.

Tests that:
1. `coi shell` in workspace A whose config sets [container] alias and one
   `[[mounts.default]]` registers the alias for A
2. `coi shell <alias>` run from A starts: the project config loads once,
   so the single mount does not conflict with a copy of itself

A fake HOME keeps the alias registry (~/.coi/aliases.json) to this test.
"""

import os

from support.helpers import (
    kill_workspace_containers,
    start_background_shell,
    workspace_containers,
    write_workspace_container_config,
)

ALIAS = "ownprojalias"


def test_alias_from_own_project(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """
    Launching an alias from its own project must not load the project config
    twice: the double merge made the single `[[mounts.default]]` entry
    conflict with its own copy ("nested mount paths detected").

    Flow:
    1. coi shell --background from A (config: alias + one mount), then coi
       kill: the registry maps the alias to A
    2. coi shell --background <alias> from A: the session starts
    """
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    env = {**os.environ, "HOME": str(fake_home), "COI_USE_DUMMY": "1"}
    mount_dir = tmp_path / "mount"
    mount_dir.mkdir()
    config = write_workspace_container_config(workspace_dir, alias=ALIAS)
    with open(config, "a") as f:
        f.write(f'\n[[mounts.default]]\nhost = "{mount_dir}"\ncontainer = "/mnt/e2e"\n')

    try:
        # === Phase 1: register the alias for A ===

        start_background_shell(coi_binary, workspace_dir, env, cwd=workspace_dir)
        kill_workspace_containers(coi_binary, workspace_dir, env)

        # === Phase 2: the alias launched from A starts ===

        name, _ = start_background_shell(
            coi_binary, workspace_dir, env, cwd=workspace_dir, extra_args=(ALIAS,)
        )
        assert name in workspace_containers(workspace_dir), (
            f"coi shell {ALIAS} from A should start A's container, got {name}"
        )
        kill_workspace_containers(coi_binary, workspace_dir, env)
    finally:
        if workspace_containers(workspace_dir):
            kill_workspace_containers(coi_binary, workspace_dir, env)
