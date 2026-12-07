"""coi shell with a read-only single-file mount inside the tool's config dir.

The file-mount form of #1232: a host script mounted read-only at
/home/code/.claude/statusline-command.sh (referenced from settings.json, so
edits on the host show up live). The fail-fast `chown -R /home/code/.claude`
setupCLIConfig runs before copying anything (#1187) reaches the mounted file
and fails with EROFS, so none of the host's login, settings, CLAUDE.md or
~/.claude.json was copied in.

A fix that only skips child directory mounts would still fail here.
"""

from support.helpers import exec_in, start_background_shell, write_trusted_coi_config
from support.tool_config import (
    assert_claude_config_seeded,
    assert_read_only,
    seed_fake_claude_home,
)

STATUSLINE = "/home/code/.claude/statusline-command.sh"


def test_readonly_file_mount_under_tool_config(
    coi_binary, cleanup_containers, workspace_dir, tmp_path
):
    fake_home = seed_fake_claude_home(tmp_path)
    script = tmp_path / "statusline-command.sh"
    script.write_text("#!/bin/sh\necho coi-statusline\n")
    script.chmod(0o755)

    env = write_trusted_coi_config(
        f"""
[[mounts.default]]
host = "{script}"
container = "{STATUSLINE}"
readonly = true
"""
    )
    env["HOME"] = str(fake_home)
    env["COI_USE_DUMMY"] = "1"

    container_name, result = start_background_shell(
        coi_binary, str(workspace_dir), env, slot=1, timeout=180
    )
    output = result.stdout + result.stderr

    code, out = exec_in(coi_binary, container_name, f"sh {STATUSLINE}")
    assert code == 0 and "coi-statusline" in out, f"read-only file mount missing: {out}"
    assert_read_only(coi_binary, container_name, STATUSLINE)

    assert "Failed to setup claude config" not in output, output
    assert_claude_config_seeded(coi_binary, container_name, output)
