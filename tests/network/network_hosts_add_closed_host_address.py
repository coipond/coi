"""
Test for coi hosts add - warning for a host address the entry leaves closed.

A `coi hosts add` entry that names an address of the coi host opens it only
on its ports (else allowed_ports); without any, the address stays closed and
coi warns. With allow_host_access the host is open whatever the entry says,
and the warning is false — the container's rules, not the caller's config,
decide.

Tests that:
1. on a container whose rules keep the host closed, adding the bridge gateway
   without ports warns
2. on a container launched with allow_host_access, the same add warns nothing
3. the same holds in allowlist mode, whose input chain keeps its DNS rejects
   even with allow_host_access on
"""

import subprocess

from support.helpers import start_background_shell, write_trusted_coi_config
from support.project_allowlist import CLOSED_HOST_TEXT, host_gateway


def test_hosts_add_closed_host_address(coi_binary, workspace_dir, cleanup_containers):
    """
    Flow:
    1. Start a restricted session (the host is closed) and add the bridge
       gateway with no ports
    2. Start one with allow_host_access and add the same address
    3. Start an allowlist one with allow_host_access and add it too
    """
    gateway = host_gateway()

    def hosts_add(env, slot):
        name, _ = start_background_shell(coi_binary, workspace_dir, env, slot=slot, timeout=240)
        result = subprocess.run(
            [coi_binary, "hosts", "add", name, gateway, "host.internal"],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        assert result.returncode == 0, f"coi hosts add should succeed: {result.stderr}"
        return result.stdout + result.stderr

    # === Phase 1: the container keeps the host closed: the warning is true ===
    env = write_trusted_coi_config('[network]\nmode = "restricted"\n')
    output = hosts_add(env, 1)
    assert CLOSED_HOST_TEXT in output, f"Should warn about the closed host. Output:\n{output}"

    # === Phase 2: allow_host_access opens the host: no warning ===
    env = write_trusted_coi_config('[network]\nmode = "restricted"\nallow_host_access = true\n')
    output = hosts_add(env, 2)
    assert CLOSED_HOST_TEXT not in output, (
        f"allow_host_access opens the host, nothing should be printed. Output:\n{output}"
    )

    # === Phase 3: allowlist mode keeps its DNS rejects with allow_host_access
    # on; they must not read as a closed host ===
    env = write_trusted_coi_config(
        '[network]\nmode = "allowlist"\nallowed_domains = []\n'
        "allow_local_network_access = true\nallow_host_access = true\n"
    )
    output = hosts_add(env, 3)
    assert CLOSED_HOST_TEXT not in output, (
        f"allow_host_access opens the host, nothing should be printed. Output:\n{output}"
    )
