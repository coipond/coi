"""
Test for coi shell - warning for an entry that names a host address without ports.

In restricted and allowlist mode a [[network.hosts]] or allowed_domains entry
opens an address of the host only on the entry's ports (else allowed_ports).
Without any, the address stays closed.

Tests that:
1. restricted mode prints one [setup] warning for a [[network.hosts]] entry
2. allowlist mode prints one [setup] warning for an allowed_domains entry
3. the session's stderr log has the warning too
4. with allow_host_access on the host is open: no warning on screen or in the log
"""

from support.helpers import session_log_path, start_background_shell, write_trusted_coi_config
from support.project_allowlist import CLOSED_HOST_TEXT, assert_one_closed_host_warning, host_gateway


def test_shell_warns_closed_host_address(coi_binary, workspace_dir, cleanup_containers):
    """
    Flow:
    1. Start a session with a [[network.hosts]] entry for the bridge gateway, no ports
    2. Start one with an allowed_domains entry for it, no ports
    3. Start one with the hosts entry and allow_host_access on
    """
    gateway = host_gateway()

    def check_session(slot, network_config, setting):
        env = write_trusted_coi_config(f"[network]\n{network_config}")
        name, result = start_background_shell(
            coi_binary, workspace_dir, env, slot=slot, timeout=240
        )
        assert_one_closed_host_warning(
            result.stdout + result.stderr, setting, gateway, prefix="[setup] "
        )
        assert_one_closed_host_warning(
            session_log_path(name, "stderr").read_text(), setting, gateway
        )

    # === Phase 1: restricted mode, [[network.hosts]] entry ===
    check_session(
        1,
        f'mode = "restricted"\n[[network.hosts]]\nip = "{gateway}"\nhostnames = ["host.internal"]\n',
        "[[network.hosts]]",
    )

    # === Phase 2: allowlist mode, allowed_domains entry ===
    check_session(2, f'mode = "allowlist"\nallowed_domains = ["{gateway}"]\n', "allowed_domains")

    # === Phase 3: allow_host_access opens the host: no warning, screen or log ===
    env = write_trusted_coi_config(
        "[network]\n"
        'mode = "restricted"\nallow_host_access = true\n'
        f'[[network.hosts]]\nip = "{gateway}"\nhostnames = ["host.internal"]\n'
    )
    name, result = start_background_shell(coi_binary, workspace_dir, env, slot=3, timeout=240)
    output = result.stdout + result.stderr
    assert CLOSED_HOST_TEXT not in output, f"allow_host_access opens the host. Output:\n{output}"
    assert CLOSED_HOST_TEXT not in session_log_path(name, "stderr").read_text(), (
        "allow_host_access opens the host, the session log must hold no warning"
    )
