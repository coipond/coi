"""
Test for coi shell - the host has no omp agent.db.

Tests that:
1. With an empty ~/.omp/agent (no agent.db) on the host, coi prints no
   sealed-store warning.
2. The session starts.

Flow:
- throwaway HOME with an empty ~/.omp/agent (no agent.db)
- trusted config sets [tool] name = "omp"; coi shell --background --no-tool runs
  the setup probe without launching omp
- wait for the container to come up, then check the warning is absent
"""

from support.helpers import wait_for_container_started
from support.tool_config import launch_omp_no_tool


def test_omp_no_agent_db_no_warning(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """No host agent.db prints no warning and the session starts."""
    fake_home = tmp_path / "fake_home"
    (fake_home / ".omp" / "agent").mkdir(parents=True)

    name, out = launch_omp_no_tool(coi_binary, workspace_dir, fake_home)

    assert wait_for_container_started(coi_binary, name), "the session did not start"
    assert "auth.encrypt: false" not in out, f"no agent.db must not warn:\n{out}"
