"""coi shell with the tool's state file (~/.claude.json) mounted read-only.

setupCLIConfig fixes the owner of an existing ~/.claude.json up front with a
fail-fast `chown -R`, in the same exec that creates ~/.claude (#1187). With the
file mounted read-only that chown fails with EROFS and aborts setup before
anything is copied: the container starts without .credentials.json,
settings.json or the host CLAUDE.md (#1232).

Expected: everything but the mounted file is still seeded, and the mounted
file is a warning for that file, not a failed tool config setup.
"""

from support.helpers import start_background_shell, write_trusted_coi_config
from support.tool_config import (
    STATE,
    STATE_MARKER,
    assert_claude_config_seeded,
    assert_read_only,
    read_in,
    seed_fake_claude_home,
)


def test_readonly_state_file_mount(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    fake_home = seed_fake_claude_home(tmp_path)

    env = write_trusted_coi_config(
        f"""
[[mounts.default]]
host = "{fake_home / ".claude.json"}"
container = "{STATE}"
readonly = true
"""
    )
    env["HOME"] = str(fake_home)
    env["COI_USE_DUMMY"] = "1"

    container_name, result = start_background_shell(
        coi_binary, str(workspace_dir), env, slot=1, timeout=180
    )
    output = result.stdout + result.stderr

    assert_read_only(coi_binary, container_name, STATE)
    code, out = read_in(coi_binary, container_name, STATE)
    assert code == 0 and STATE_MARKER in out, f"mounted .claude.json should be the host's: {out}"

    assert "Failed to setup claude config" not in output, output
    assert_claude_config_seeded(coi_binary, container_name, output, skip=(STATE,))
