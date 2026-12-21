"""
Test for coi shell - no exfiltration risk in allowlist network mode.

Allowlist mode filters egress to the named domains, so private host data
cannot be sent to an arbitrary address: the grants report drops the Risk row
and empties the JSON exfiltration_risk list even when the tool config files
are copied.

Tests that:
1. with [network] mode = "allowlist" and Claude's config copied, the text
   report has no Risk row;
2. --json exfiltration_risk is [].
"""

from support.helpers import (
    parse_grants_json_report,
    parse_grants_report,
    start_background_shell,
    write_trusted_coi_config,
)


def test_grants_report_no_exfiltration_risk_in_allowlist_mode(
    coi_binary, cleanup_containers, workspace_dir, tmp_path
):
    """
    Flow:
    1. Start coi shell (ephemeral) in allowlist mode with Claude's config
       files on the host; the text report has no Risk row.
    2. Start again with --json; exfiltration_risk is [].
    """
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / ".credentials.json").write_text('{"token": "test"}')
    (home / ".claude.json").write_text("{}")
    env = write_trusted_coi_config(
        '[network]\nmode = "allowlist"\nallowed_domains = ["1.1.1.1", "8.8.8.8"]\n'
        "allowed_ports = [443]\n"
    )
    env["HOME"] = str(home)
    env["COI_USE_DUMMY"] = "1"

    # === Phase 1: the text report has no Risk row ===
    _, result = start_background_shell(
        coi_binary, workspace_dir, env, debug=False, timeout=180, extra_args=("--slot", "1")
    )
    rows = parse_grants_report(result.stderr)
    assert "Risk" not in rows, rows
    assert rows["Network"][0].startswith("allowlist:"), rows

    # === Phase 2: the --json report has no legs ===
    _, result = start_background_shell(
        coi_binary,
        workspace_dir,
        env,
        debug=False,
        timeout=180,
        extra_args=("--slot", "2", "--json"),
    )
    report = parse_grants_json_report(result.stderr)
    assert report["exfiltration_risk"] == [], report
