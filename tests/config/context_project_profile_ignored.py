"""
Test for coi shell - context in a project-scoped profile is ignored.

A profile under the workspace .coi/profiles is untrusted: a cloned repo can
ship it, so it must not read a host file into the container.

Tests that:
1. The file context names in .coi/profiles/NAME/config.toml is not in
   ~/SANDBOX_CONTEXT.md
2. A warning names the ignored context
"""

from pathlib import Path

from support.helpers import (
    calculate_container_name,
    container_cat,
    exit_tool_and_poweroff,
    spawn_coi,
    wait_for_container_ready,
    wait_for_prompt,
)


def test_project_profile_context_is_ignored(
    coi_binary, cleanup_containers, workspace_dir, tmp_path
):
    """
    Test that context in a project-scoped profile is ignored with a warning.

    Flow:
    1. Create .coi/profiles/repoctx/config.toml with context = <host file>
    2. Start coi shell --profile repoctx with the dummy tool
    3. Read ~/SANDBOX_CONTEXT.md in the container
    4. Verify it lacks the host file's content and the output has the warning
    """
    host_file = tmp_path / "host-file.md"
    host_file.write_text("coi-host-file-marker-55\n")
    profile_dir = Path(workspace_dir) / ".coi" / "profiles" / "repoctx"
    profile_dir.mkdir(parents=True)
    (profile_dir / "config.toml").write_text(
        f"""
context = "{host_file}"

[container]
image = "coi-default"
"""
    )
    container_name = calculate_container_name(workspace_dir, 1)

    child = spawn_coi(
        coi_binary,
        ["shell", "--workspace", workspace_dir, "--profile", "repoctx"],
        cwd=workspace_dir,
        env={"COI_USE_DUMMY": "1"},
        timeout=120,
    )
    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)
    ok, context = container_cat(coi_binary, container_name, "/home/code/SANDBOX_CONTEXT.md")
    output = exit_tool_and_poweroff(child)

    assert "WARNING: ignoring 'context' in project profile" in output, (
        f"Should warn about the ignored context. Got:\n{output}"
    )
    assert ok and "COI Sandbox Environment" in context, (
        f"~/SANDBOX_CONTEXT.md should exist. Got:\n{context}"
    )
    assert "coi-host-file-marker-55" not in context, (
        f"The host file must not reach the container. Got:\n{context}"
    )
