"""
Test for coi shell - the copied omp agent.db holds sealed credentials.

Tests that:
1. When the host ~/.omp/agent/agent.db has an auth_credentials row with a salt
   set (omp seals a credential by setting its salt), coi prints the one warning
   naming the host-side fix, exactly once.
2. The session still starts despite the warning.

Flow:
- throwaway HOME with ~/.omp/agent/agent.db built by Python sqlite3 (salt set)
- trusted config sets [tool] name = "omp"; coi shell --background --no-tool runs
  the setup probe without launching omp
- wait for the container to come up, then count the warning in coi's output
"""

from support.helpers import wait_for_container_started
from support.tool_config import launch_omp_no_tool, write_omp_agent_db


def test_omp_sealed_credentials_warning(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """A sealed host store prints the warning once and the session still starts."""
    fake_home = tmp_path / "fake_home"
    write_omp_agent_db(fake_home, ["sealed-salt"])

    name, out = launch_omp_no_tool(coi_binary, workspace_dir, fake_home)

    assert wait_for_container_started(coi_binary, name), "the session did not start"
    # "auth.encrypt: false" is the host fix named only by omp's sealed-store
    # warning (internal/tool/omp.go); count it so a doubled print is caught.
    assert out.count("auth.encrypt: false") == 1, f"expected the warning exactly once:\n{out}"
