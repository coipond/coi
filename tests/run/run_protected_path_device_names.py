"""
Test for coi run - each user-added protected path gets its own valid device.

Tests that:
1. Protected paths whose plain Incus device name is invalid (`@`, space, `+`,
   `:`, a trailing `_`, over 63 characters) are mounted, and the run succeeds
2. Pairs that once mapped to one name (`ab`/`a.b`, `a-b`/`a/b`), a name
   equal to a default's (`husky` vs `.husky`) and one in the form of a hashed
   name each get their own device
3. Every such path is read-only in the container; the workspace root is not
"""

import subprocess
from pathlib import Path

from support.helpers import (
    TOUCH_PROBE_SCRIPT,
    calculate_container_name,
    container_devices,
    devices_on_path,
    has_read_only_error,
    hashed_protect_device_name,
    make_workspace_writable,
    touch_probe_results,
    write_workspace_container_config,
)

LONG_PATH = "l" * 120

# Path -> expected device name: None is the hashed name.
EXPECTED_DEVICES = {
    "node_modules/@scope/pkg": None,
    "__pycache__": None,
    "dir with space": None,
    "c++": None,
    "x:y": None,
    LONG_PATH: None,
    "ab": "protect-ab",
    "a.b": None,
    "a-b": None,
    "a/b": "protect-a-b",
    "husky": None,
    "0123456789abcdef": None,
}


def _expected_name(path):
    return EXPECTED_DEVICES[path] or hashed_protect_device_name(path)


def test_run_protected_path_device_names(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that awkward and colliding protected paths each get one read-only device.

    Flow:
    1. Create every path as a dir and protect it in the workspace .coi/config.toml
       of a persistent container
    2. coi run a command that tries to create a file in each path and the root
    3. Verify each write result
    4. Verify the stopped container has exactly one read-only device per path,
       named as expected
    """
    workspace = Path(workspace_dir)
    for path in EXPECTED_DEVICES:
        (workspace / path).mkdir(parents=True)
    listed = ", ".join(f'"{p}"' for p in EXPECTED_DEVICES)
    (workspace / ".coi").mkdir()
    (workspace / ".coi" / "config.toml").write_text(
        f"[security]\nadditional_protected_paths = [{listed}]\n"
    )
    write_workspace_container_config(workspace_dir, persistent=True)
    make_workspace_writable(workspace_dir)

    # === Phase 1: write into every protected path ===
    result = subprocess.run(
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
            *EXPECTED_DEVICES,
            ".",
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    combined = result.stdout + result.stderr
    assert result.returncode == 0, f"coi run must succeed. Output:\n{combined}"

    lines = touch_probe_results(combined)
    for path in EXPECTED_DEVICES:
        assert has_read_only_error(lines.get(path, "")), (
            f"{path} must be read-only. Output:\n{combined}"
        )
        assert not (workspace / path / "probe").exists(), f"{path}/probe must not reach the host"
    assert lines.get(".") == "WROTE", f"the workspace root must stay writable. Output:\n{combined}"

    # === Phase 2: one device per path ===
    devices = container_devices(calculate_container_name(workspace_dir, 1))
    for path in EXPECTED_DEVICES:
        on_path = devices_on_path(devices, f"/workspace/{path}")
        assert on_path == [_expected_name(path)], (
            f"{path} must have exactly device {_expected_name(path)}, got {on_path}"
        )
        assert devices[on_path[0]].get("readonly") == "true", devices[on_path[0]]
