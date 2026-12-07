"""coi shell with a read-only directory mount inside the tool's config dir (#1232).

A user can expose live host files Coi does not seed itself (skills, agents) by
mounting them read-only under /home/code/.claude. Disk devices attach before
the container starts, so the mount is already there when setupCLIConfig seeds
the tool config.

Since v0.18.0 (#1187), setupCLIConfig fixes ownership up front with a fail-fast
`chown -R /home/code/.claude`. chown on a read-only mount fails with EROFS even
when the owner already matches, so the whole setup aborted before copying
anything in: the container started without .credentials.json (logged out),
settings.json, the host CLAUDE.md and ~/.claude.json, after only a warning:

    Warning: Failed to setup claude config: failed to create .claude directory:
    exit status 1: chown: changing ownership of '/home/code/.claude/skills':
    Read-only file system

The test mounts a host dir read-only at /home/code/.claude/skills and asserts
every host file was still copied in and the mount is still there, read-only.
"""

from support.helpers import exec_in, start_background_shell, write_trusted_coi_config
from support.tool_config import (
    assert_claude_config_seeded,
    assert_read_only,
    seed_fake_claude_home,
)

SKILLS = "/home/code/.claude/skills"


def test_readonly_mount_under_tool_config(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    fake_home = seed_fake_claude_home(tmp_path)
    skills = tmp_path / "skills"
    (skills / "demo").mkdir(parents=True)
    (skills / "demo" / "SKILL.md").write_text("demo skill\n")

    env = write_trusted_coi_config(
        f"""
[[mounts.default]]
host = "{skills}"
container = "{SKILLS}"
readonly = true
"""
    )
    env["HOME"] = str(fake_home)
    env["COI_USE_DUMMY"] = "1"

    container_name, result = start_background_shell(
        coi_binary, str(workspace_dir), env, slot=1, timeout=180
    )
    output = result.stdout + result.stderr

    code, out = exec_in(coi_binary, container_name, f"cat {SKILLS}/demo/SKILL.md")
    assert code == 0 and "demo skill" in out, f"read-only mount missing: {out}"
    assert_read_only(coi_binary, container_name, SKILLS)

    assert "Failed to setup claude config" not in output, output
    assert_claude_config_seeded(coi_binary, container_name, output)
