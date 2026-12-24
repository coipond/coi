"""
Test for coi shell --resume - a persistent container renames old protect devices.

Tests that:
1. A stopped persistent container holding a user-added protected path under
   its old plain device name (`protect-c-d` for `c-d`, `protect-yz` for `y.z`)
   comes up on coi shell --resume
2. The old device is replaced by the hashed one: one device per path, no
   duplicate or stale protect-* device
3. The paths stay read-only in the container
"""

import shlex
from pathlib import Path

from support.helpers import (
    TOUCH_PROBE_SCRIPT,
    calculate_container_name,
    container_devices,
    devices_on_path,
    exec_in,
    exit_tool_and_poweroff,
    has_read_only_error,
    hashed_protect_device_name,
    kill_coi_and_stop_container,
    rename_container_device,
    spawn_coi,
    touch_probe_results,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    write_trusted_coi_config,
)

# Path -> the plain device name coi used before hashing it.
OLD_NAMES = {"c-d": "protect-c-d", "y.z": "protect-yz"}


def test_shell_protected_path_device_rename_persistent(
    coi_binary, cleanup_containers, workspace_dir
):
    """
    Test that coi shell reuse moves a protected path from its old device name.

    Flow:
    1. Protect c-d and y.z, start a persistent shell session, poweroff
    2. While the container is stopped, replace each hashed device by one under
       the old plain name, as an older coi set it up
    3. coi shell --resume: verify the container comes up, each path has only
       its hashed device and is read-only
    """
    listed = ", ".join(f'"{p}"' for p in OLD_NAMES)
    # A persistent shell keeps host_immutable's +i flags across poweroff; off,
    # so the test workspace stays removable.
    env = write_trusted_coi_config(
        "[container]\npersistent = true\n\n"
        f"[security]\nhost_immutable = false\nadditional_protected_paths = [{listed}]\n"
    )
    env["COI_USE_DUMMY"] = "1"
    for path in OLD_NAMES:
        (Path(workspace_dir) / path).mkdir()
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: first session creates the hashed devices, then stops ===
    child = spawn_coi(coi_binary, ["shell"], cwd=workspace_dir, env=env, timeout=120)
    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)
    exit_tool_and_poweroff(child)
    status = wait_for_incus_status(container_name, "STOPPED")
    assert status == "STOPPED", f"{container_name} should be STOPPED, got {status!r}"

    # === Phase 2: give each path its old plain device name ===
    devices = container_devices(container_name)
    for path, old in OLD_NAMES.items():
        hashed = hashed_protect_device_name(path)
        assert devices_on_path(devices, f"/workspace/{path}") == [hashed], devices
        rename_container_device(container_name, hashed, old)

    # === Phase 3: resume renames the devices ===
    child2 = spawn_coi(coi_binary, ["shell", "--resume"], cwd=workspace_dir, env=env, timeout=120)
    try:
        wait_for_container_ready(child2, timeout=60)
        devices = container_devices(container_name)
        _, output = exec_in(
            coi_binary,
            container_name,
            shlex.join(["sh", "-c", TOUCH_PROBE_SCRIPT, "sh", *OLD_NAMES]),
        )
        lines = touch_probe_results(output)
        for path, old in OLD_NAMES.items():
            hashed = hashed_protect_device_name(path)
            assert devices_on_path(devices, f"/workspace/{path}") == [hashed], devices
            assert old not in devices, f"stale {old} kept: {devices}"
            assert devices[hashed].get("readonly") == "true", devices
            assert has_read_only_error(lines.get(path, "")), (
                f"{path} must stay read-only. Output:\n{output}"
            )
    finally:
        kill_coi_and_stop_container(child2, container_name)
