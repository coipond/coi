"""
Test for coi shell - restart_on_max_duration starts a new session when the
stopped one holds no conversation (persistent container).

Tests that:
1. A session where nothing was sent before max_duration restarts as a new
   session on the same slot, in the same container
2. The tool comes back at its prompt, not at "No previous session found to
   resume" and a bash prompt
"""

from pathlib import Path

from support.helpers import (
    calculate_container_name,
    child_output,
    container_config_get,
    expect_pattern,
    kill_coi_and_stop_container,
    spawn_coi,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    write_trusted_coi_config,
)


def test_max_duration_restart_fresh_persistent(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Start coi shell with a persistent container, max_duration = 40s and
       restart_on_max_duration = true; send nothing
    2. The limit stops the container: coi starts a new session on the slot
    3. Verify the same container runs again and the tool is at its prompt
    """
    (Path(workspace_dir) / ".coi").mkdir(exist_ok=True)
    (Path(workspace_dir) / ".coi" / "config.toml").write_text(
        """
[container]
persistent = true

[limits.runtime]
max_duration = "40s"
"""
    )
    # A project config cannot switch restart_on_max_duration on: it would
    # restart the session past the session limit. Trusted scope only.
    env = write_trusted_coi_config("[limits.runtime]\nrestart_on_max_duration = true\n")
    container_name = calculate_container_name(workspace_dir, 1)

    child = spawn_coi(
        coi_binary,
        ["shell"],
        cwd=workspace_dir,
        env={**env, "COI_USE_DUMMY": "1"},
        timeout=240,
    )
    try:
        wait_for_container_ready(child, timeout=90)
        wait_for_prompt(child, timeout=90)
        uuid_before = container_config_get(container_name, "volatile.uuid")
        assert uuid_before, f"no volatile.uuid on {container_name}"

        expect_pattern(
            child,
            r"max_duration reached: starting a new session \(restart_on_max_duration; "
            r"session \S+ has no conversation to resume\)",
            timeout=150,
        )
        # Printed by the new tool only: the stream is read in order.
        expect_pattern(child, r"Session: [0-9a-f-]+", timeout=150)
        wait_for_prompt(child, timeout=90)

        assert wait_for_incus_status(container_name, "RUNNING", timeout=30) == "RUNNING"
        assert container_config_get(container_name, "volatile.uuid") == uuid_before, (
            "a persistent container must be started again, not replaced"
        )
        output = child_output(child)
        assert "No previous session found to resume" not in output, (
            f"a session with nothing to resume must start fresh:\n{output}"
        )
        assert "Resuming session:" not in output, "nothing was sent: no resume"
    finally:
        kill_coi_and_stop_container(child, container_name)
