"""
Test for coi run - a reused persistent container renames old protect devices.

Tests that:
1. A stopped persistent container holding a user-added protected path under
   its old plain device name (`protect-a-b` for `a-b`, `protect-xy` for `x.y`)
   restarts on the next coi run
2. The old device is replaced by the hashed one: one device per path, no
   duplicate or stale protect-* device
3. The paths stay read-only in the container
"""

import subprocess
from pathlib import Path

from support.helpers import (
    TOUCH_PROBE_SCRIPT,
    calculate_container_name,
    container_devices,
    hashed_protect_device_name,
    make_workspace_writable,
    touch_probe_results,
    write_workspace_container_config,
)

# Path -> the plain device name coi used before hashing it.
OLD_NAMES = {"a-b": "protect-a-b", "x.y": "protect-xy"}


def _run(coi_binary, workspace_dir):
    return subprocess.run(
        [
            coi_binary,
            "run",
            "--workspace",
            workspace_dir,
            "--",
            "sh",
            "-c",
            TOUCH_PROBE_SCRIPT,
            "sh",
            *OLD_NAMES,
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )


def _devices_on(devices, path):
    return sorted(n for n, d in devices.items() if d.get("path") == f"/workspace/{path}")


def test_run_protected_path_device_rename_reuse(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that coi run reuse moves a protected path from its old device name.

    Flow:
    1. Protect a-b and x.y in a persistent container's workspace config, coi run
    2. While it is stopped, replace each hashed device by one under the old
       plain name, as an older coi set it up
    3. coi run again: verify it restarts the container, the paths are read-only
       and each has only its hashed device
    """
    workspace = Path(workspace_dir)
    for path in OLD_NAMES:
        (workspace / path).mkdir()
    listed = ", ".join(f'"{p}"' for p in OLD_NAMES)
    (workspace / ".coi").mkdir()
    (workspace / ".coi" / "config.toml").write_text(
        f"[security]\nadditional_protected_paths = [{listed}]\n"
    )
    write_workspace_container_config(workspace_dir, persistent=True)
    make_workspace_writable(workspace_dir)
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: first run creates the hashed devices ===
    first = _run(coi_binary, workspace_dir)
    assert first.returncode == 0, f"first run failed:\n{first.stdout}{first.stderr}"
    running = subprocess.run(
        [coi_binary, "container", "running", container_name],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert running.returncode != 0, "the persistent container must be stopped between runs"

    # === Phase 2: give each path its old plain device name ===
    devices = container_devices(container_name)
    for path, old in OLD_NAMES.items():
        assert _devices_on(devices, path) == [hashed_protect_device_name(path)], devices
        device = devices[hashed_protect_device_name(path)]
        for argv in (
            [
                "incus",
                "config",
                "device",
                "remove",
                container_name,
                hashed_protect_device_name(path),
            ],
            ["incus", "config", "device", "add", container_name, old, "disk"]
            + [f"{k}={v}" for k, v in device.items() if k != "type"],
        ):
            r = subprocess.run(argv, capture_output=True, text=True, timeout=30)
            assert r.returncode == 0, f"{argv} failed: {r.stderr}"
    devices = container_devices(container_name)
    for path, old in OLD_NAMES.items():
        assert _devices_on(devices, path) == [old], devices

    # === Phase 3: reuse renames the devices ===
    second = _run(coi_binary, workspace_dir)
    combined = second.stdout + second.stderr
    assert second.returncode == 0, f"reuse run must succeed. Output:\n{combined}"
    assert "Restarting existing persistent container" in combined, (
        f"the second run must reuse the stopped container. Output:\n{combined}"
    )
    lines = touch_probe_results(combined)
    devices = container_devices(container_name)
    for path, old in OLD_NAMES.items():
        assert "Read-only file system" in lines.get(path, ""), (
            f"{path} must stay read-only. Output:\n{combined}"
        )
        assert _devices_on(devices, path) == [hashed_protect_device_name(path)], devices
        assert old not in devices, f"stale {old} kept: {devices}"
        assert devices[hashed_protect_device_name(path)].get("readonly") == "true", devices
