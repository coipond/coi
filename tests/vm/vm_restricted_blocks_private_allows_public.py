"""
Test for the VM backend - restricted mode blocks a private address and lets the
public internet through.

The target is the host's bridge gateway (an RFC1918 address the host listens on
for every interface). Control: in open mode the same request reaches it, so the
block in restricted mode comes from coi's rules and not from the network.
"""

import re

from support.vm import coi_run, host_listener, vm_env

PROBE = (
    "gw=$(ip route | awk '/^default/ {print $3; exit}'); "
    "echo GATEWAY=$gw; "
    "echo PRIVATE=$(curl -s -m 8 -o /dev/null -w '%{http_code}' http://$gw:PORT/ || true); "
    "echo PUBLIC=$(curl -s -m 15 -o /dev/null -w '%{http_code}' https://example.com/ || true)"
)


def _codes(result):
    return dict(re.findall(r"^(GATEWAY|PRIVATE|PUBLIC)=(\S*)$", result.stdout, re.M))


def test_vm_restricted_blocks_private_allows_public(coi_binary, workspace_dir, cleanup_vms):
    with host_listener() as port:
        script = PROBE.replace("PORT", str(port))

        control = coi_run(coi_binary, workspace_dir, vm_env(network="open"), script)
        assert control.returncode == 0, f"open-mode run failed. stderr: {control.stderr}"
        open_codes = _codes(control)
        assert open_codes.get("PRIVATE") not in (None, "", "000"), (
            f"control: the gateway listener is unreachable even in open mode ({open_codes}); "
            "the block below would prove nothing"
        )

        restricted = coi_run(coi_binary, workspace_dir, vm_env(network="restricted"), script)
        assert restricted.returncode == 0, f"restricted run failed. stderr: {restricted.stderr}"
        codes = _codes(restricted)
        assert codes.get("PRIVATE") in ("", "000"), (
            f"restricted mode let the guest reach the private gateway: {codes}"
        )
        assert codes.get("PUBLIC") == "200", f"the public internet is unreachable: {codes}"
