"""
Trusted `writable_paths` can take `.claude/hooks` back out of protection.

`.claude/hooks` is in the default protected_paths, mounted read-only when it
exists at session start. The opt-out is `writable_paths` in trusted-scope
config (`security.writable_paths` in `~/.coi/config.toml` or `$COI_CONFIG`);
paths not named there keep their protection.

Tests that: with trusted `writable_paths = [".claude/hooks"]` the container can
modify a hook script again, while `.claude/settings.json` — not opted out —
stays read-only.
"""

import os
from pathlib import Path

from support.helpers import assert_read_only_error
from support.helpers import (
    make_workspace_writable as _make_workspace_writable,
)
from support.helpers import (
    run_coi_in_workspace as _run,
)


def test_trusted_writable_paths_opt_out(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """security.writable_paths in trusted-scope config ($COI_CONFIG) re-allows writes."""
    hooks_dir = Path(workspace_dir) / ".claude" / "hooks"
    hooks_dir.mkdir(parents=True)
    (hooks_dir / "x.sh").write_text("original\n")
    (Path(workspace_dir) / ".claude" / "settings.json").write_text('{"hooks": {}}\n')
    _make_workspace_writable(workspace_dir)

    # $COI_CONFIG is trusted; it may remove the protection.
    trusted_config = tmp_path / "coi.toml"
    trusted_config.write_text('[security]\nwritable_paths = [".claude/hooks"]\n')
    env = dict(os.environ)
    env["COI_CONFIG"] = str(trusted_config)

    write = _run(
        coi_binary,
        workspace_dir,
        ["sh", "-c", "printf changed > /workspace/.claude/hooks/x.sh"],
        env=env,
    )
    assert write.returncode == 0, (
        "Trusted writable_paths should allow writing .claude/hooks.\n"
        f"stdout: {write.stdout}\nstderr: {write.stderr}"
    )
    assert (hooks_dir / "x.sh").read_text() == "changed"

    # settings.json was NOT opted out, so it stays read-only.
    locked = _run(
        coi_binary,
        workspace_dir,
        ["sh", "-c", "printf changed > /workspace/.claude/settings.json"],
        env=env,
    )
    assert locked.returncode != 0, (
        "settings.json was not in writable_paths and must stay read-only.\n"
        f"returncode: {locked.returncode}\nstdout: {locked.stdout}\nstderr: {locked.stderr}"
    )
    assert_read_only_error(locked.stdout + locked.stderr, "/workspace/.claude/settings.json")
