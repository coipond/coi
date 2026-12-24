"""
A restricted coi shell starts when sbin is not on the caller's PATH (#1370).

On Debian a regular user's PATH has no /usr/sbin or /sbin. coi looked nft up
on the caller's PATH only, and a restricted session stopped with "nft not
installed, boot block skipped".

Tests that, with Debian's PATH:
1. A restricted coi shell starts.
2. Its rules block a private address.
"""

from support.helpers import (
    exec_in,
    start_background_shell,
    without_sbin_on_path,
    write_trusted_coi_config,
)


def test_restricted_shell_starts_without_sbin_on_path(
    coi_binary, workspace_dir, cleanup_containers
):
    env, coi = without_sbin_on_path(
        write_trusted_coi_config('[network]\nmode = "restricted"\n'), coi_binary
    )
    name, result = start_background_shell(coi, workspace_dir, env)
    assert "nft not installed" not in result.stderr + result.stdout

    _, out = exec_in(
        coi_binary,
        name,
        "curl -s -o /dev/null --connect-timeout 3 http://10.0.0.1 && echo REACHED || echo BLOCKED",
    )
    assert "BLOCKED" in out, f"restricted mode let a private address through: {out}"
