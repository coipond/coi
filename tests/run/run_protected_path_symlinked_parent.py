"""
Test for coi run - a protected path below a symlinked dir is refused.

Tests that:
1. A protected path whose parent dir is a symlink to a dir outside the
   workspace is refused with a warning naming the path and the symlink
2. coi creates nothing through the symlink on the host
3. The other protected paths (a user-added dir and .git/hooks) are still
   read-only in the container, and the run succeeds
"""

import subprocess
from pathlib import Path

from support.helpers import make_workspace_writable

PROBES = (".tool-cfg/probe", ".git/hooks/probe", "plain-probe")


def test_run_protected_path_symlinked_parent(
    coi_binary, cleanup_containers, workspace_dir, tmp_path
):
    """
    Test that a protected path below a symlinked dir is skipped, not followed.

    Flow:
    1. git init the workspace, create .tool-cfg, link cfgdir to a dir outside
       the workspace
    2. Protect cfgdir/tool.json and .tool-cfg in the workspace .coi/config.toml
    3. coi run a command that tries to create a file in .tool-cfg, .git/hooks
       and the workspace root
    4. Verify the warning, the empty outside dir and the write results
    """
    workspace = Path(workspace_dir)
    outside = tmp_path / "outside"
    outside.mkdir()
    subprocess.run(["git", "init", "-q", workspace_dir], check=True, capture_output=True)
    (workspace / ".tool-cfg").mkdir()
    (workspace / "cfgdir").symlink_to(outside)
    (workspace / ".coi").mkdir()
    (workspace / ".coi" / "config.toml").write_text(
        '[security]\nadditional_protected_paths = ["cfgdir/tool.json", ".tool-cfg"]\n'
    )
    make_workspace_writable(workspace_dir)

    script = (
        f"for p in {' '.join(PROBES)}; do "
        'if err=$(touch "/workspace/$p" 2>&1); then echo "$p: WROTE"; else echo "$p: $err"; fi; '
        "done"
    )
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "sh", "-c", script],
        capture_output=True,
        text=True,
        timeout=180,
    )

    combined = result.stdout + result.stderr
    assert result.returncode == 0, f"coi run must succeed. Output:\n{combined}"
    assert "parent dir cfgdir of cfgdir/tool.json is a symlink" in result.stderr, (
        f"expected the refusal warning. stderr:\n{result.stderr}"
    )
    created = list(outside.iterdir())
    assert created == [], f"nothing may be created through the symlink: {created}"

    lines = {line.split(": ", 1)[0]: line for line in combined.splitlines() if ": " in line}
    for probe in PROBES[:2]:
        # Not has_read_only_error: it accepts EPERM, which the host immutable bit
        # gives here even when the read-only mount is lost.
        assert "Read-only file system" in lines.get(probe, ""), (
            f"{probe} must be read-only. Output:\n{combined}"
        )
        assert not (workspace / probe).exists(), f"{probe} must not reach the host"
    assert lines.get("plain-probe") == "plain-probe: WROTE", (
        f"an unprotected path must stay writable. Output:\n{combined}"
    )
    assert (workspace / "plain-probe").exists()
