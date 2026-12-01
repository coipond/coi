"""
Test for coi run - `opencode2 upgrade` works (#964).

OpenCode v2 is installed with mise; upstream's `opencode upgrade` cannot
detect that ("Could not detect the installation method"), so coi's opencode2
wrapper handles `upgrade` itself.

Tests that:
1. `opencode2 upgrade 2.2.0` installs that version, removes the others, and
   opencode2 runs it
2. `opencode2 upgrade` then installs the newest 2.x
"""

import re
import subprocess

COMMAND = (
    "opencode2 upgrade 2.2.0 >/dev/null && "
    'echo "PINNED=$(opencode2 --version)" && '
    'echo "INSTALLED=$(MISE_DATA_DIR=~/.local/share/coi/opencode2-mise mise ls --installed '
    '| wc -l)" && '
    "{ command -v opencode || echo NO_OPENCODE; } && "
    "opencode2 upgrade >/dev/null && "
    'echo "LATEST=$(opencode2 --version)"'
)


def test_opencode2_upgrade(coi_binary, cleanup_containers, workspace_dir):
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "sh", "-c", COMMAND],
        capture_output=True,
        text=True,
        timeout=300,
        stdin=subprocess.DEVNULL,
    )
    out = result.stdout + result.stderr
    assert result.returncode == 0, f"opencode2 upgrade failed:\n{out}"
    assert "PINNED=opencode v2.2.0" in out, out
    assert "INSTALLED=1" in out, f"upgrade must remove the other versions:\n{out}"
    assert "NO_OPENCODE" in out, f"an upgrade must not put an `opencode` command on PATH:\n{out}"
    latest = re.search(r"^LATEST=opencode v(2\.\d+\.\d+)$", out, re.MULTILINE)
    assert latest, out
    assert latest.group(1) != "2.2.0", f"upgrade must install the newest 2.x:\n{out}"
