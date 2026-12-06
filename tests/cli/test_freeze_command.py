"""
Test for coi freeze - freeze a running container, and its refusals.

Tests that:
1. `coi freeze` without a name freezes the workspace's running container
2. `coi list --status frozen` lists it with the reason `user`
3. `coi freeze` on a frozen container fails: already frozen
4. `coi unfreeze` resumes it
5. `coi freeze` refuses a running non-coi container and leaves it running
6. `coi freeze` refuses a stopped coi container
"""

import json
import subprocess

from support.helpers import calculate_container_name, incus_status


def _coi(coi_binary, *args):
    return subprocess.run(
        [coi_binary, *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_freeze_command(coi_binary, cleanup_containers, workspace_dir, foreign_containers):
    container_name = calculate_container_name(workspace_dir, 1)

    result = _coi(coi_binary, "container", "launch", "coi-default", container_name)
    assert result.returncode == 0, f"launch failed: {result.stderr}"

    # === Phase 1: freeze the workspace's container ===

    result = _coi(coi_binary, "freeze", "--workspace", workspace_dir)
    assert result.returncode == 0, f"coi freeze failed: {result.stderr}"
    assert f"Froze container: {container_name}" in result.stderr, result.stderr
    assert incus_status(container_name) == "FROZEN"

    result = _coi(coi_binary, "list", "--status", "frozen", "--format", "json")
    assert result.returncode == 0, f"list --status frozen failed: {result.stderr}"
    containers = {c["name"]: c for c in json.loads(result.stdout)["active_containers"]}
    assert container_name in containers, f"the frozen container is missing: {list(containers)}"
    assert containers[container_name]["state_reason"] == "user"

    # === Phase 2: freezing again fails ===

    result = _coi(coi_binary, "freeze", container_name)
    assert result.returncode != 0, "freezing a frozen container must fail"
    assert "already frozen" in result.stdout + result.stderr, result.stderr

    # === Phase 3: unfreeze resumes it ===

    result = _coi(coi_binary, "unfreeze", container_name)
    assert result.returncode == 0, f"coi unfreeze failed: {result.stderr}"
    assert incus_status(container_name) == "RUNNING"

    # === Phase 4: a non-coi container is refused ===

    foreign = foreign_containers["running"]
    result = _coi(coi_binary, "freeze", foreign)
    assert result.returncode != 0, "freezing a non-coi container must fail"
    assert "is not a Coi container" in result.stdout + result.stderr, result.stderr
    assert incus_status(foreign) == "RUNNING"

    # === Phase 5: a stopped container is refused ===

    result = _coi(coi_binary, "container", "stop", container_name, "--force")
    assert result.returncode == 0, f"stop failed: {result.stderr}"
    result = _coi(coi_binary, "freeze", container_name)
    assert result.returncode != 0, "freezing a stopped container must fail"
    assert "is not running" in result.stdout + result.stderr, result.stderr
