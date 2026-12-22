"""
Test for coi container exists - a regex metacharacter in the name matches nothing.

Tests that:
1. Launch a container
2. exists answers yes for the exact name
3. exists answers no for a name whose metacharacter would match as a regex
"""

import subprocess
import time

from support.helpers import calculate_container_name


def test_exists_metacharacter_name(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that exists matches the name literally, not as a regex.

    Flow:
    1. Launch a container
    2. exists returns 0 for the exact name
    3. exists returns 1 for "<name minus last char>.": no container has that
       literal name, but the unquoted filter ^...$ is a regex that matches the
       launched container
    4. Cleanup
    """
    container_name = calculate_container_name(workspace_dir, 1)
    pattern_name = container_name[:-1] + "."

    def exists(name):
        return subprocess.run(
            [coi_binary, "container", "exists", name],
            capture_output=True,
            text=True,
            timeout=30,
        )

    # === Phase 1: Launch container ===

    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"

    # === Phase 2: exists answers yes for the exact name ===

    deadline = time.monotonic() + 30
    while True:
        probe = exists(container_name)
        if probe.returncode == 0 or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    assert probe.returncode == 0, (
        f"Exists should return 0 for the launched container. stderr: {probe.stderr}"
    )

    # === Phase 3: a metacharacter name matches no container ===

    probe = exists(pattern_name)
    assert probe.returncode == 1, (
        f"Exists should return 1 for {pattern_name!r}, got {probe.returncode}"
    )

    # === Phase 4: Cleanup ===

    subprocess.run(
        [coi_binary, "container", "delete", container_name, "--force"],
        capture_output=True,
        timeout=30,
    )
