"""
Test for coi run - warning for an allowed_domains name that resolves to the host.

Allowlist mode opens an address of the coi host only for a literal entry, so
a name that resolves to one stays closed. The warning about it used to go only
to the session log file, which coi run discards.

Tests that:
1. coi run prints one warning on stderr for a name resolving to a host address
2. nothing is printed with allow_host_access on
"""

from support.helpers import run_coi_in_workspace, write_trusted_coi_config

RESOLVED_TEXT = "resolves to 127.0.0.1, an address of this host"


def test_run_warns_resolved_host_address(coi_binary, workspace_dir, cleanup_containers):
    """
    Flow:
    1. Run with allowed_domains = ["localhost"], which resolves to 127.0.0.1
    2. Run the same with allow_host_access = true
    """

    def run(network_config):
        env = write_trusted_coi_config(f"[network]\n{network_config}")
        result = run_coi_in_workspace(
            coi_binary, workspace_dir, ["echo", "ran"], env=env, timeout=240
        )
        assert result.returncode == 0, f"coi run should succeed. stderr: {result.stderr}"
        assert "Network isolation applied" in result.stderr, result.stderr
        assert RESOLVED_TEXT not in result.stdout, f"stdout is the command's. Got: {result.stdout}"
        return result.stderr

    # === Phase 1: the name resolves to a host address: one warning ===
    stderr = run('mode = "allowlist"\nallowed_domains = ["localhost"]\n')
    warning = f"Warning: allowed_domains name localhost {RESOLVED_TEXT}"
    assert warning in stderr, f"Should warn about localhost. stderr:\n{stderr}"
    assert stderr.count(RESOLVED_TEXT) == 1, f"Should warn once. stderr:\n{stderr}"

    # === Phase 2: allow_host_access opens the host: no warning ===
    stderr = run('mode = "allowlist"\nallowed_domains = ["localhost"]\nallow_host_access = true\n')
    assert RESOLVED_TEXT not in stderr, (
        f"allow_host_access opens the host, nothing should be printed. stderr:\n{stderr}"
    )
