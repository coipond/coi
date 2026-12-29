"""
A `.claude/hooks` directory present at session start is read-only inside the container.

`.claude/hooks` is in the default protected_paths: a directory that exists at
session start is mounted read-only, so its files cannot be modified or added
to from inside the container, and an in-container `git checkout` or `pull`
cannot update a tracked file in it. The rest of `.claude` stays writable and
`.claude/settings.json` keeps its own protection.

Tests that: a present `.claude/hooks` is readable, but modifying its files or
adding to it fails, while a plain file in `.claude` stays writable and
`.claude/settings.json` stays read-only.
"""

from pathlib import Path

from support.helpers import assert_read_only_error
from support.helpers import (
    make_workspace_writable as _make_workspace_writable,
)
from support.helpers import (
    run_coi_in_workspace as _run,
)


def test_hooks_dir_readonly_when_present(coi_binary, cleanup_containers, workspace_dir):
    """A present .claude/hooks is readable but cannot be modified or added to."""
    hooks_dir = Path(workspace_dir) / ".claude" / "hooks"
    hooks_dir.mkdir(parents=True)
    (hooks_dir / "x.sh").write_text("original\n")
    (Path(workspace_dir) / ".claude" / "notes.txt").write_text("original\n")
    (Path(workspace_dir) / ".claude" / "settings.json").write_text('{"hooks": {}}\n')
    # Only the read-only mount, not file permissions, may stop a write.
    _make_workspace_writable(workspace_dir)

    # Guard against false-pass: the hook script must be visible inside the
    # container, and a plain file in .claude must stay writable.
    ok = _run(
        coi_binary,
        workspace_dir,
        [
            "sh",
            "-c",
            "cat /workspace/.claude/hooks/x.sh >/dev/null && printf changed > /workspace/.claude/notes.txt",
        ],
    )
    assert ok.returncode == 0, (
        f"Reading the hook script and writing notes.txt should succeed.\n"
        f"stdout: {ok.stdout}\nstderr: {ok.stderr}"
    )
    assert (Path(workspace_dir) / ".claude" / "notes.txt").read_text() == "changed"

    modify = _run(
        coi_binary,
        workspace_dir,
        ["sh", "-c", "printf changed > /workspace/.claude/hooks/x.sh"],
    )
    assert modify.returncode != 0, (
        f"Writing the hook script should fail (read-only).\n"
        f"returncode: {modify.returncode}\nstdout: {modify.stdout}\nstderr: {modify.stderr}"
    )
    assert_read_only_error(modify.stdout + modify.stderr, "/workspace/.claude/hooks/x.sh")
    assert (hooks_dir / "x.sh").read_text() == "original\n"

    plant = _run(
        coi_binary,
        workspace_dir,
        ["sh", "-c", "printf changed > /workspace/.claude/hooks/new.sh"],
    )
    assert plant.returncode != 0, (
        f"Creating a new file in the hooks dir should fail (read-only).\n"
        f"returncode: {plant.returncode}\nstdout: {plant.stdout}\nstderr: {plant.stderr}"
    )
    assert_read_only_error(plant.stdout + plant.stderr, "/workspace/.claude/hooks/new.sh")
    assert not (hooks_dir / "new.sh").exists()

    # The settings file keeps its own protection.
    settings = _run(
        coi_binary,
        workspace_dir,
        ["sh", "-c", "printf changed > /workspace/.claude/settings.json"],
    )
    assert settings.returncode != 0, (
        f"Writing settings.json should fail (read-only).\n"
        f"returncode: {settings.returncode}\nstdout: {settings.stdout}\nstderr: {settings.stderr}"
    )
    assert_read_only_error(settings.stdout + settings.stderr, "/workspace/.claude/settings.json")
    assert (Path(workspace_dir) / ".claude" / "settings.json").read_text() == '{"hooks": {}}\n'
