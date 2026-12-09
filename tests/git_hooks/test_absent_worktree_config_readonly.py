"""
Test for coi run - an absent config.worktree of a root linked worktree is read-only.

git reads .git/worktrees/<name>/config.worktree under extensions.worktreeConfig,
and `git worktree add` creates none, so a container could plant one. Tests that:
1. coi creates the absent file empty on the host at launch
2. writing it from the container fails with a read-only error
3. the host file is still empty after the session
"""

import subprocess
from pathlib import Path

from support.helpers import GIT, make_workspace_writable, run_coi_in_workspace

CONTAINER_PATH = "/workspace/.git/worktrees/wt/config.worktree"


def test_absent_per_worktree_config_readonly(coi_binary, workspace_dir, cleanup_containers):
    """An absent .git/worktrees/wt/config.worktree is created empty and read-only."""
    ws = Path(workspace_dir)
    for argv in (
        ["init", "-q"],
        ["commit", "-q", "--allow-empty", "-m", "init"],
        ["worktree", "add", "-q", "wt"],
    ):
        subprocess.run([*GIT, *argv], cwd=ws, check=True, capture_output=True)
    config_worktree = ws / ".git" / "worktrees" / "wt" / "config.worktree"
    assert config_worktree.parent.is_dir(), "git made no worktree admin dir"
    assert not config_worktree.exists(), "precondition: config.worktree absent"
    make_workspace_writable(workspace_dir)

    result = run_coi_in_workspace(
        coi_binary,
        workspace_dir,
        [
            "sh",
            "-c",
            f"test -f {CONTAINER_PATH} && ! test -s {CONTAINER_PATH} && echo EMPTY_FILE; "
            f"echo '[core]' >> {CONTAINER_PATH}",
        ],
    )

    output = result.stdout + result.stderr
    assert "EMPTY_FILE" in result.stdout, f"no empty config.worktree at launch: {output}"
    assert result.returncode != 0, f"write should have failed: {output}"
    # EPERM: coi also sets the host immutable bit where allowed (CI)
    assert any(m in output.lower() for m in ("read-only file system", "operation not permitted")), (
        f"expected read-only error, got: {output}"
    )
    assert config_worktree.is_file(), "host config.worktree must exist after the session"
    assert config_worktree.read_text() == "", "host config.worktree must stay empty"
