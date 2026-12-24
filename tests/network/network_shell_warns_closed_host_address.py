"""
Test for coi shell - warning for an entry that names a host address without ports.

In restricted and allowlist mode a [[network.hosts]] or allowed_domains entry
opens an address of the host only on the entry's ports (else allowed_ports).
Without any, the address stays closed.

Tests that:
1. restricted mode prints one [setup] warning for a [[network.hosts]] entry
2. allowlist mode prints one [setup] warning for an allowed_domains entry
3. the session's stderr log has the warning too
"""

from support.helpers import session_log_path, start_background_shell, write_trusted_coi_config
from support.project_allowlist import host_gateway

CLOSED = "is an address of this host and opens no port on it"


def test_shell_warns_closed_host_address(coi_binary, workspace_dir, cleanup_containers):
    """
    Flow:
    1. Start a session with a [[network.hosts]] entry for the bridge gateway, no ports
    2. Start one with an allowed_domains entry for it, no ports
    """
    gateway = host_gateway()

    def assert_warns(slot, network_config, entry):
        env = write_trusted_coi_config(f"[network]\n{network_config}")
        name, result = start_background_shell(
            coi_binary, workspace_dir, env, slot=slot, timeout=240
        )
        warning = f"Warning: {entry} entry {gateway} {CLOSED}"
        output = result.stdout + result.stderr
        assert f"[setup] {warning}" in output, f"Should warn in [setup] output. Got:\n{output}"
        assert output.count(CLOSED) == 1, f"Should warn once. Got:\n{output}"
        log = session_log_path(name, "stderr").read_text()
        assert warning in log, f"Should log the warning. Got:\n{log}"

    # === Phase 1: restricted mode, [[network.hosts]] entry ===
    assert_warns(
        1,
        f'mode = "restricted"\n[[network.hosts]]\nip = "{gateway}"\nhostnames = ["host.internal"]\n',
        "[[network.hosts]]",
    )

    # === Phase 2: allowlist mode, allowed_domains entry ===
    assert_warns(2, f'mode = "allowlist"\nallowed_domains = ["{gateway}"]\n', "allowed_domains")
