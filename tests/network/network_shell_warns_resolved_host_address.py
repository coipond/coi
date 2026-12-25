"""
Test for coi shell - warning for an allowed_domains name that resolves to the host.

Allowlist mode opens an address of the coi host only for a literal entry, so
a name that resolves to one stays closed. The warning about it used to reach
the session log file only, never the screen.

Tests that:
1. coi shell prints the warning as a [setup] line
2. the session's stderr log has the warning too
"""

from support.helpers import session_log_path, start_background_shell, write_trusted_coi_config

RESOLVED_TEXT = "resolves to 127.0.0.1, an address of this host"
WARNING = f"Warning: allowed_domains name localhost {RESOLVED_TEXT}"


def test_shell_warns_resolved_host_address(coi_binary, workspace_dir, cleanup_containers):
    """
    Flow:
    1. Start a session with allowed_domains = ["localhost"], which resolves
       to 127.0.0.1
    2. Check the [setup] line on screen and the session's stderr log
    """
    env = write_trusted_coi_config(
        '[network]\nmode = "allowlist"\nallowed_domains = ["localhost"]\n'
    )
    name, result = start_background_shell(coi_binary, workspace_dir, env, timeout=240)
    output = result.stdout + result.stderr
    assert f"[setup] {WARNING}" in output, f"Should warn in [setup] output. Output:\n{output}"
    assert output.count(RESOLVED_TEXT) == 1, f"Should warn once. Output:\n{output}"
    logged = session_log_path(name, "stderr").read_text()
    assert WARNING in logged, f"The session log should keep the warning. Got:\n{logged}"
