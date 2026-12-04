"""
Host tool configs that run code without a prompt are read-only when present.

Host tools run or load these workspace files without asking: pre-commit and
lefthook on `git commit`, MCP and agent configs, JetBrains startup tasks, dev
container `initializeCommand`, npm/yarn/pnpm config, irb/pry rc files and mise
config. The workspace persists to the host, so a contained agent that could
edit one could run code on the host later. Coi mounts each one read-only when
it exists at session start (no placeholder is created for an absent one).

Tests that:
1. each such file or dir is readable inside the container
2. a write to it (or a new file planted in a dir) fails
3. the host copy is byte-identical afterwards
"""

import shlex
import subprocess

import pytest

from support.helpers import (
    calculate_container_name,
)
from support.helpers import (
    make_workspace_writable as _make_workspace_writable,
)

FILES = [
    ".pre-commit-config.yaml",
    "lefthook.yml",
    ".lefthook.yml",
    "lefthook-local.yml",
    ".lefthook-local.yml",
    ".mcp.json",
    ".gemini/settings.json",
    ".cursor/hooks.json",
    ".devcontainer.json",
    ".npmrc",
    ".yarnrc.yml",
    ".pnpmfile.cjs",
    ".pnpmfile.mjs",
    ".irbrc",
    "irbrc",
    "_irbrc",
    ".pryrc",
    "mise.toml",
    ".mise.toml",
    "mise.local.toml",
    ".mise.local.toml",
    ".tool-versions",
]
DIRS = [".lefthook", ".lefthook-local", ".idea", ".devcontainer"]

# Inside each protected dir: an existing file the test overwrites.
DIR_FILE = "existing.cfg"


def _snapshot(root):
    return {
        str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()
    }


def _probe_script():
    lines = []
    for rel in FILES:
        path = shlex.quote(f"/workspace/{rel}")
        lines.append(f'cat {path} >/dev/null 2>&1; echo "read {rel} $?"')
        lines.append(f'(printf pwned > {path}) 2>/dev/null; echo "write {rel} $?"')
    for rel in DIRS:
        existing = shlex.quote(f"/workspace/{rel}/{DIR_FILE}")
        planted = shlex.quote(f"/workspace/{rel}/planted")
        lines.append(f'cat {existing} >/dev/null 2>&1; echo "read {rel} $?"')
        lines.append(
            f"rc=1; (printf pwned > {existing}) 2>/dev/null && rc=0; "
            f"(printf pwned > {planted}) 2>/dev/null && rc=0; "
            f'echo "write {rel} $rc"'
        )
    return "\n".join(lines)


@pytest.fixture(scope="module")
def probe(coi_binary, tmp_path_factory):
    """One `coi run` that reads and writes every path; per-path results."""
    workspace = tmp_path_factory.mktemp("autorun") / "workspace"
    workspace.mkdir()
    for rel in FILES:
        host = workspace / rel
        host.parent.mkdir(parents=True, exist_ok=True)
        host.write_text(f"original {rel}\n")
    for rel in DIRS:
        (workspace / rel).mkdir()
        (workspace / rel / DIR_FILE).write_text(f"original {rel}\n")
    # Only the read-only mount, not file permissions, may stop a write.
    _make_workspace_writable(str(workspace))
    before = _snapshot(workspace)

    try:
        result = subprocess.run(
            [coi_binary, "run", "--", "sh", "-c", _probe_script()],
            capture_output=True,
            text=True,
            timeout=180,
            cwd=workspace,
        )
    finally:
        for slot in range(1, 11):
            subprocess.run(
                [
                    coi_binary,
                    "container",
                    "delete",
                    calculate_container_name(str(workspace), slot),
                    "--force",
                ],
                capture_output=True,
                timeout=30,
                check=False,
            )

    codes = {}
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] in ("read", "write"):
            codes[(parts[0], parts[1])] = parts[2]
    return {
        "workspace": workspace,
        "before": before,
        "after": _snapshot(workspace),
        "codes": codes,
        "output": f"stdout: {result.stdout}\nstderr: {result.stderr}",
    }


@pytest.mark.parametrize("rel", FILES + DIRS)
def test_present_autorun_config_is_readonly(probe, rel):
    """The path is readable, a write fails and the host copy is unchanged."""
    codes = probe["codes"]
    assert codes.get(("read", rel)) == "0", f"{rel} must be readable.\n{probe['output']}"
    assert codes.get(("write", rel)) not in (None, "0"), (
        f"Writing {rel} must fail (read-only).\n{probe['output']}"
    )

    prefix = rel + "/"
    before = {k: v for k, v in probe["before"].items() if k == rel or k.startswith(prefix)}
    after = {k: v for k, v in probe["after"].items() if k == rel or k.startswith(prefix)}
    assert before, f"test setup did not create {rel}"
    assert after == before, f"host copy of {rel} changed: {after!r}"
