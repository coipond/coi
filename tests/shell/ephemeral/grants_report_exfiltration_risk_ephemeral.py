"""
Test for coi shell - the grants report Risk row and exfiltration_risk field.

The report warns when private host data meets public egress: content the agent
reads can be steered to send that data out. Restricted mode lets public egress
out, so the tool config files copied from the host make a risk; the report
names the legs and how to remove one.

Tests that:
1. in restricted mode with Claude's config copied, the text report has a Risk
   row naming the tool config files and public egress (restricted);
2. --json exfiltration_risk lists the same legs: the tool_files host paths
   and the egress mode.
"""

import os

from support.helpers import (
    parse_grants_json_report,
    parse_grants_report,
    start_background_shell,
)


def _claude_home(tmp_path):
    """A host HOME holding Claude's login and state files, so the session
    copies private tool config into the container."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / ".credentials.json").write_text('{"token": "test"}')
    (home / ".claude.json").write_text("{}")
    return home


def test_grants_report_exfiltration_risk(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """
    Flow:
    1. Start coi shell (ephemeral, default restricted mode) with Claude's
       config files on the host; read the Risk row of the text report.
    2. Start again with --json; check exfiltration_risk holds the same legs.
    """
    home = _claude_home(tmp_path)
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["COI_USE_DUMMY"] = "1"

    # === Phase 1: the text report Risk row ===
    _, result = start_background_shell(
        coi_binary, workspace_dir, env, debug=False, timeout=180, extra_args=("--slot", "1")
    )
    rows = parse_grants_report(result.stderr)
    assert rows["Risk"] == [
        "exfiltration: tool config (.credentials.json, .claude.json) + public egress (restricted)",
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
    assert [leg["kind"] for leg in legs] == ["tool_files", "egress"], legs
    assert legs[0]["items"] == [
        f"{home}/.claude/.credentials.json",
        f"{home}/.claude.json",
    ], legs
    assert legs[1]["items"] == ["restricted"], legs
