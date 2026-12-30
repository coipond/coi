"""Test for coi shell - a .claude/hooks directory in the workspace is read-only.

Tests that:
1. Create <workspace>/.claude/hooks with a hook script
2. Start an ephemeral shell
3. Verify /workspace/.claude/hooks is present and the session user cannot write it
4. Verify /workspace/.claude itself stays writable

The Go tests drive the security layer with a fake device manager; this test
proves the protection on a real `coi shell` launch. A hook script in
<workspace>/.claude/hooks runs without a prompt on the host, so it is
protected when present: read-only in the container, while .claude itself
stays writable (only the listed paths are read-only, the parent is pinned
read-write).
"""

import os
from pathlib import Path

from support.helpers import exec_in, make_workspace_writable, start_background_shell
from support.tool_config import assert_read_only


def test_claude_hooks_readonly_in_shell(coi_binary, cleanup_containers, workspace_dir):
    hooks = Path(workspace_dir) / ".claude" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / "pre-tool-use.sh").write_text("#!/bin/sh\necho hook\n")
    # Only the read-only mount, not file permissions, may stop a write.
    make_workspace_writable(workspace_dir)

    env = {**os.environ, "COI_USE_DUMMY": "1"}
    container_name, _ = start_background_shell(coi_binary, workspace_dir, env, timeout=180)

    assert_read_only(coi_binary, container_name, "/workspace/.claude/hooks")

    # .claude itself stays writable: only the listed paths are read-only.
    code, out = exec_in(
        coi_binary,
        container_name,
        "touch /workspace/.claude/.coi-write-probe && echo WROTE",
        user=1000,
    )
    assert code == 0 and "WROTE" in out, f".claude should stay writable: {out}"
