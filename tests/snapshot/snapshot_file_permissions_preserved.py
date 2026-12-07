"""
Test for coi snapshot restore - file permissions are preserved across snapshot restore.

Tests that:
1. File permissions are preserved across snapshot restore
"""

import json
import subprocess

from support.helpers import calculate_container_name, wait_for_container_started


def test_file_permissions_preserved(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that file permissions are preserved across snapshot restore.

    Flow:
    1. Create file with specific permissions (chmod 600)
    2. Snapshot
    3. Change permissions (chmod 777)
    4. Restore
    5. Verify permissions are back to 600
    """
    container_name = calculate_container_name(workspace_dir, 1)
    snapshot_name = "permissions-test"
    test_file = "/root/permissions-test.txt"

    # === Phase 1: Launch container ===
    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
    assert wait_for_container_started(coi_binary, container_name), (
        f"Container {container_name} should start"
    )

    # === Phase 2: Create file with chmod 600 ===
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "bash",
            "-c",
            f"echo 'secret' > {test_file} && chmod 600 {test_file}",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Creating file with permissions should succeed"

    # Verify permissions are 600
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--capture",
            "--",
            "stat",
            "-c",
            "%a",
            test_file,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Checking permissions should succeed"
    output = json.loads(result.stdout)
    assert "600" in output["stdout"], "File should have 600 permissions"

    # === Phase 3: Create snapshot ===
    result = subprocess.run(
        [coi_binary, "snapshot", "create", snapshot_name, "-c", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Snapshot create should succeed"

    # === Phase 4: Change permissions to 777 ===
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "chmod", "777", test_file],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Changing permissions should succeed"

    # Verify permissions are now 777
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--capture",
            "--",
            "stat",
            "-c",
            "%a",
            test_file,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Checking permissions should succeed"
    output = json.loads(result.stdout)
    assert "777" in output["stdout"], "File should have 777 permissions before restore"

    # === Phase 5: Restore snapshot ===
    result = subprocess.run(
        [coi_binary, "container", "stop", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Container stop should succeed"

    result = subprocess.run(
        [coi_binary, "snapshot", "restore", snapshot_name, "-c", container_name, "-f"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Snapshot restore should succeed"

    result = subprocess.run(
        [coi_binary, "container", "start", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, "Container start should succeed"
    assert wait_for_container_started(coi_binary, container_name), (
        f"Container {container_name} should start"
    )

    # === Phase 6: Verify permissions restored to 600 ===
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--capture",
            "--",
            "stat",
            "-c",
            "%a",
            test_file,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Checking permissions should succeed"
    output = json.loads(result.stdout)
    assert "600" in output["stdout"], "File permissions should be restored to 600"

    # === Cleanup ===
    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
