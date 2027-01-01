"""
Test for coi shell - `coi shell <alias> -w <dir>` keeps the alias's workspace.

Tests that:
1. `coi shell` in workspace A whose config sets [container] alias registers
   the alias for A
2. `coi shell <alias> -w B` starts A's container, none for B, and prints
   "Warning: alias '<alias>' uses workspace <A>; ignoring -w <B>" on stderr
3. `coi shell <alias> -w A` prints no such warning
4. `coi shell <alias> -w <symlink to A>` prints no such warning

A fake HOME keeps the alias registry (~/.coi/aliases.json) to this test.
"""

import json
import os

from support.helpers import (
    kill_workspace_containers,
    start_background_shell,
    workspace_containers,
    write_workspace_container_config,
)

ALIAS = "otherwsalias"


def test_alias_ignores_other_workspace(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """
    An alias's registered workspace wins over -w, with a warning only when -w
    names another directory.

    Flow:
    1. coi shell --background from A (config alias), then coi kill: the
       registry maps the alias to A
    2. coi shell --background <alias> -w B from B: the warning, A's container,
       no container for B
    3. coi shell --background <alias> -w A from B: no warning
    4. coi shell --background <alias> -w <symlink to A> from B: no warning
    """
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    env = {**os.environ, "HOME": str(fake_home), "COI_USE_DUMMY": "1"}
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other = str(other_dir)
    write_workspace_container_config(workspace_dir, alias=ALIAS)

    try:
        # === Phase 1: register the alias for A ===

        start_background_shell(coi_binary, workspace_dir, env, cwd=workspace_dir)
        kill_workspace_containers(coi_binary, workspace_dir, env)
        registry = json.loads((fake_home / ".coi" / "aliases.json").read_text())
        assert registry.get(ALIAS, {}).get("workspace") == workspace_dir, (
            f"alias {ALIAS} should be registered for {workspace_dir}: {registry}"
        )

        # === Phase 2: -w B is ignored with a warning ===

        name, result = start_background_shell(
            coi_binary, other, env, cwd=other, extra_args=(ALIAS,)
        )
        warning = f"Warning: alias '{ALIAS}' uses workspace {workspace_dir}; ignoring -w {other}"
        assert warning in result.stderr, f"expected {warning!r} on stderr:\n{result.stderr}"
        assert name in workspace_containers(workspace_dir), (
            f"coi shell {ALIAS} -w {other} should start A's container, got {name}"
        )
        assert not workspace_containers(other), (
            f"coi shell {ALIAS} -w {other} should start no container for {other}"
        )
        kill_workspace_containers(coi_binary, workspace_dir, env)

        # === Phase 3: -w A prints no warning ===

        _, result = start_background_shell(
            coi_binary, workspace_dir, env, cwd=other, extra_args=(ALIAS,)
        )
        assert "ignoring -w" not in result.stderr, (
            f"-w naming the alias's own workspace should not warn:\n{result.stderr}"
        )
        kill_workspace_containers(coi_binary, workspace_dir, env)

        # === Phase 4: -w a symlink to A prints no warning ===

        link = tmp_path / "a-link"
        link.symlink_to(workspace_dir)
        _, result = start_background_shell(
            coi_binary, str(link), env, cwd=other, extra_args=(ALIAS,)
        )
        assert "ignoring -w" not in result.stderr, (
            f"-w naming the alias's workspace through a symlink should not warn:\n{result.stderr}"
        )
        kill_workspace_containers(coi_binary, workspace_dir, env)
    finally:
        if workspace_containers(other):
            kill_workspace_containers(coi_binary, other, env)
