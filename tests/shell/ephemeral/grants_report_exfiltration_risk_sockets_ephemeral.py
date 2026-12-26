"""
Test for coi shell - a forwarded socket is an exfiltration risk leg.

A forwarded host socket is private data the container can reach, so in
restricted mode it appears in the exfiltration risk by its container path,
next to the public egress leg.

Tests that:
1. with a [[sockets]] entry and restricted mode, the text report's Risk row
   names the sockets leg by its container path and the public egress;
2. --json exfiltration_risk has the sockets and egress legs.
"""

from support.helpers import (
    HostSocket,
    parse_grants_json_report,
    parse_grants_report,
    start_background_shell,
    write_trusted_coi_config,
)


def test_grants_report_exfiltration_risk_sockets(
    coi_binary, cleanup_containers, workspace_dir, tmp_path
):
    """
    Flow:
    1. Bind a host Unix socket; start coi shell (ephemeral, default restricted
       mode) forwarding it; read the Risk row of the text report.
    2. Start again with --json; exfiltration_risk has the sockets and egress
       legs.
    """
    sock = HostSocket("broker.sock")
    # An empty HOME keeps tool config out: the sockets leg stands alone.
    home = tmp_path / "home"
    home.mkdir()
    env = write_trusted_coi_config(
        f'[[sockets]]\nhost = "{sock.path}"\ncontainer = "/tmp/broker.sock"\n'
    )
    env["HOME"] = str(home)
    env["COI_USE_DUMMY"] = "1"
    try:
        # === Phase 1: the text report names the socket ===
        _, result = start_background_shell(
            coi_binary,
            workspace_dir,
            env,
            debug=False,
            timeout=180,
            extra_args=("--slot", "1"),
        )
        rows = parse_grants_report(result.stderr)
        assert rows["Risk"] == [
            "exfiltration: sockets (/tmp/broker.sock) + public egress (restricted)",
            "content the agent reads can steer it to send these out; remove a leg:"
            ' [network] mode = "allowlist", or grant less',
        ], rows

        # === Phase 2: the --json report legs ===
        _, result = start_background_shell(
            coi_binary,
            workspace_dir,
            env,
            debug=False,
            timeout=180,
            extra_args=("--slot", "2", "--json"),
        )
        legs = parse_grants_json_report(result.stderr)["exfiltration_risk"]
        assert [leg["kind"] for leg in legs] == ["sockets", "egress"], legs
        assert legs[0]["items"] == ["/tmp/broker.sock"], legs
        assert legs[1]["items"] == ["restricted"], legs
    finally:
        sock.close()
