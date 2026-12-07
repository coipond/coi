"""coi shell with the tool's settings file itself mounted read-only.

A user may mount ~/.claude/settings.json read-only so the agent cannot change
its own settings (hooks, permissions). setupCLIConfig cannot merge the sandbox
settings into that file, but that must not cost the rest of the config:
- the up-front `chown -R /home/code/.claude` fails with EROFS on the mounted
  file and aborts setup before anything is copied (#1232), and
- past that, the failed write of the merged settings.json returns an error,
  so ~/.claude.json (seeded after it) is never copied in.

Expected: the login, CLAUDE.md and ~/.claude.json are still seeded, and the
mounted settings.json still holds the host's content.
"""

from support.helpers import start_background_shell, write_trusted_coi_config
from support.tool_config import (
    SETTINGS,
    SETTINGS_MARKER,
    assert_claude_config_seeded,
    assert_read_only,
    read_in,
    seed_fake_claude_home,
)


def test_readonly_settings_mount(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    fake_home = seed_fake_claude_home(tmp_path)

    env = write_trusted_coi_config(
        f"""
[[mounts.default]]
host = "{fake_home / ".claude" / "settings.json"}"
container = "{SETTINGS}"
readonly = true
"""
    )
    env["HOME"] = str(fake_home)
    env["COI_USE_DUMMY"] = "1"

    container_name, result = start_background_shell(
        coi_binary, str(workspace_dir), env, slot=1, timeout=180
    )
    output = result.stdout + result.stderr

    assert_read_only(coi_binary, container_name, SETTINGS)
    code, out = read_in(coi_binary, container_name, SETTINGS)
    assert code == 0 and SETTINGS_MARKER in out, (
        f"mounted settings.json should be the host's: {out}"
    )

    assert_claude_config_seeded(coi_binary, container_name, output, skip=(SETTINGS,))
