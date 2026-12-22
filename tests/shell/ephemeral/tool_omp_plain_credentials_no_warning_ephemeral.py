"""
Test for coi shell - the copied omp agent.db holds plaintext credentials.

Tests that:
1. When the host ~/.omp/agent/agent.db has auth_credentials rows with a NULL
   salt (plaintext, not sealed), coi prints no sealed-store warning.
2. The session starts.

Flow:
- throwaway HOME with ~/.omp/agent/agent.db built by Python sqlite3 (salt NULL)
- trusted config sets [tool] name = "omp"; coi shell --background --no-tool runs
  the setup probe without launching omp
- wait for the container to come up, then check the warning is absent
"""

from support.helpers import wait_for_container_started
from support.tool_config import launch_omp_no_tool, write_omp_agent_db


def test_omp_plain_credentials_no_warning(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """A plaintext host store (salt NULL) prints no warning and the session starts."""
    fake_home = tmp_path / "fake_home"
    write_omp_agent_db(fake_home, [None])

    name, out = launch_omp_no_tool(coi_binary, workspace_dir, fake_home)

    assert wait_for_container_started(coi_binary, name), "the session did not start"
    assert "auth.encrypt: false" not in out, f"a plaintext store must not warn:\n{out}"
