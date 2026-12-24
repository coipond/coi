"""
Test for coi run - warning for an entry that names a host address without ports.

In restricted and allowlist mode a [[network.hosts]] or allowed_domains entry
opens an address of the host only on the entry's ports (else allowed_ports).
Without any, the address stays closed.

Tests that:
1. restricted mode prints one warning on stderr for a [[network.hosts]] entry
2. allowlist mode prints one warning on stderr for an allowed_domains entry
3. an entry with ports gets no warning
"""

from support.helpers import run_coi_in_workspace, write_trusted_coi_config
from support.project_allowlist import host_gateway

CLOSED = "is an address of this host and opens no port on it"


def test_run_warns_closed_host_address(coi_binary, workspace_dir, cleanup_containers):
    """
    Flow:
    1. Run with a [[network.hosts]] entry for the bridge gateway, no ports
    2. Run with an allowed_domains entry for it, no ports
    3. Run with an allowed_domains entry for it, with a port
    """
    gateway = host_gateway()

    def run(network_config):
        env = write_trusted_coi_config(f"[network]\n{network_config}")
        result = run_coi_in_workspace(
            coi_binary, workspace_dir, ["echo", "ran"], env=env, timeout=240
        )
        assert result.returncode == 0, f"coi run should succeed. stderr: {result.stderr}"
        assert "Network isolation applied" in result.stderr, result.stderr
        assert CLOSED not in result.stdout, f"stdout is the command's. Got: {result.stdout}"
        return result.stderr

    # === Phase 1: restricted mode, [[network.hosts]] entry ===
    stderr = run(
        f'mode = "restricted"\n[[network.hosts]]\nip = "{gateway}"\nhostnames = ["host.internal"]\n'
    )
    assert f"Warning: [[network.hosts]] entry {gateway} {CLOSED}" in stderr, stderr
    assert stderr.count(CLOSED) == 1, f"Should warn once. stderr:\n{stderr}"

    # === Phase 2: allowlist mode, allowed_domains entry ===
    stderr = run(f'mode = "allowlist"\nallowed_domains = ["{gateway}"]\n')
    assert f"Warning: allowed_domains entry {gateway} {CLOSED}" in stderr, stderr
    assert stderr.count(CLOSED) == 1, f"Should warn once. stderr:\n{stderr}"

    # === Phase 3: an entry with ports ===
    stderr = run(f'mode = "allowlist"\nallowed_domains = ["{gateway}:8080"]\n')
    assert CLOSED not in stderr, f"Should not warn about an open port. stderr:\n{stderr}"
