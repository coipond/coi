"""coi shell with a read-only mount inside the tool's config dir (issue #1232).

A user can expose live host files Coi does not seed itself (skills, agents, a
statusline script) by mounting them read-only under /home/code/.claude. Disk
devices attach before the container starts, so the mount is already there when
setupCLIConfig seeds the tool config.

Since v0.18.0 (#1187), setupCLIConfig fixes ownership up front with a fail-fast
`chown -R /home/code/.claude`. chown on a read-only mount fails with EROFS even
when the owner already matches, so the whole setup aborted before copying
anything in: the container started without .credentials.json (logged out),
settings.json, the host CLAUDE.md and ~/.claude.json, after only a warning:

    Warning: Failed to setup claude config: failed to create .claude directory:
    exit status 1: chown: changing ownership of '/home/code/.claude/skills':
    Read-only file system

The test seeds a fake host HOME with Claude's login and state files, mounts a
host dir read-only at /home/code/.claude/skills, and asserts that every file
was still copied in and the mount is still there and read-only.
"""

from support.helpers import exec_in, start_background_shell, write_trusted_coi_config

HOST_CLAUDE_MD_MARKER = "host-claude-md-marker-1232"


def test_readonly_mount_under_tool_config(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    fake_home = tmp_path / "fake_home"
    claude_dir = fake_home / ".claude"
    claude_dir.mkdir(parents=True)
    (claude_dir / ".credentials.json").write_text('{"token": "test-1232"}')
    (claude_dir / "settings.json").write_text('{"theme": "dark"}')
    (claude_dir / "CLAUDE.md").write_text(f"# {HOST_CLAUDE_MD_MARKER}\n")
    (fake_home / ".claude.json").write_text('{"numStartups": 1}')

    skills = tmp_path / "skills"
    (skills / "demo").mkdir(parents=True)
    (skills / "demo" / "SKILL.md").write_text("demo skill\n")

    env = write_trusted_coi_config(
        f"""
[[mounts.default]]
host = "{skills}"
container = "/home/code/.claude/skills"
readonly = true
"""
    )
    env["HOME"] = str(fake_home)
    env["COI_USE_DUMMY"] = "1"

    container_name, result = start_background_shell(
        coi_binary, str(workspace_dir), env, slot=1, timeout=180
    )
    output = result.stdout + result.stderr

    # The mount must really be there and read-only, or the test proves nothing.
    code, out = exec_in(coi_binary, container_name, "cat /home/code/.claude/skills/demo/SKILL.md")
    assert code == 0 and "demo skill" in out, f"read-only mount missing: {out}"
    code, out = exec_in(
        coi_binary,
        container_name,
        "touch /home/code/.claude/skills/x",
        user=1000,
    )
    assert code != 0, f"mount under .claude should be read-only: {out}"

    assert "Failed to setup claude config" not in output, output

    for path in (
        "/home/code/.claude/.credentials.json",
        "/home/code/.claude/settings.json",
        "/home/code/.claude.json",
    ):
        code, out = exec_in(coi_binary, container_name, f"test -f {path} && echo PRESENT")
        assert code == 0 and "PRESENT" in out, (
            f"{path} should be seeded despite the read-only mount: {out}\n{output}"
        )

    code, out = exec_in(coi_binary, container_name, "cat /home/code/.claude/.credentials.json")
    assert "test-1232" in out, f"credentials should be the host's: {out}"
    code, out = exec_in(coi_binary, container_name, "cat /home/code/.claude/CLAUDE.md")
    assert HOST_CLAUDE_MD_MARKER in out, f"host CLAUDE.md should be copied in: {out}"

    # Seeded files belong to the session user, so the tool can read them.
    code, out = exec_in(
        coi_binary, container_name, "stat -c %u /home/code/.claude/.credentials.json"
    )
    assert out.strip().splitlines()[-1] == "1000", out
