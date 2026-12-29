"""
Test for coi container info --format json - JSON output from the Incus API.

Tests that:
1. `coi container info <name> --format json` prints valid JSON for an existing container
2. `--json` prints the same JSON
"""

import json
import subprocess

from support.helpers import calculate_container_name


def test_container_info_json_format(coi_binary, workspace_dir, cleanup_containers):
    """
    Test container info with JSON format.

    Flow:
    1. Create a stopped container with incus init (info needs no boot)
    2. Run coi container info <name> --format json and parse it
    3. Verify --json prints the same output
    """
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: Create a stopped container ===

    init = subprocess.run(
        ["incus", "init", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert init.returncode == 0, f"incus init should succeed. stderr: {init.stderr}"

    # === Phase 2: JSON format holds the instance ===

    fmt = subprocess.run(
        [coi_binary, "container", "info", container_name, "--format", "json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert fmt.returncode == 0, f"container info --format json should succeed. stderr: {fmt.stderr}"

    instance = json.loads(fmt.stdout)
    assert instance.get("name") == container_name, f"JSON should hold the name. Got: {instance}"

    # === Phase 3: --json prints the same output ===

    alias = subprocess.run(
        [coi_binary, "container", "info", container_name, "--json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert alias.returncode == 0, f"container info --json should succeed. stderr: {alias.stderr}"
    assert alias.stdout == fmt.stdout, "--json must print the same JSON as --format json"
