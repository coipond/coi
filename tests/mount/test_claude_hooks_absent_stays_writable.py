"""
An absent `.claude/hooks` is not created at session start and stays writable.

`.claude/hooks` is in the default protected_paths, protected only when present:
a workspace without it gets no placeholder and no mount, so the container can
still create the directory and write in it.

Tests that: with no `.claude/hooks` at launch, the container can create it and
write a file into it, and the file persists to the host.
"""

from pathlib import Path

from support.helpers import (
    make_workspace_writable as _make_workspace_writable,
)
from support.helpers import (
    run_coi_in_workspace as _run,
)


def test_absent_hooks_dir_stays_writable(coi_binary, cleanup_containers, workspace_dir):
    """With no .claude/hooks at launch, the container can create it and write in it."""
    claude_dir = Path(workspace_dir) / ".claude"
    claude_dir.mkdir()
    assert not (claude_dir / "hooks").exists(), "test must start with no .claude/hooks"
    _make_workspace_writable(workspace_dir)

    result = _run(
        coi_binary,
        workspace_dir,
        [
            "sh",
            "-c",
            "mkdir -p /workspace/.claude/hooks && printf created > /workspace/.claude/hooks/x.sh",
        ],
    )
    assert result.returncode == 0, (
        "An absent .claude/hooks must stay writable.\n"
        f"returncode: {result.returncode}\nstdout: {result.stdout}\nstderr: {result.stderr}"
    )
    assert (claude_dir / "hooks" / "x.sh").read_text() == "created"
