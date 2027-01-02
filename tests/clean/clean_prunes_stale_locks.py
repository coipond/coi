"""
Test for coi clean - prunes lock files of containers that no longer exist.

Tests that:
1. Launch, cleanup and publish locks of a live container are kept
2. Locks of absent containers are removed, a lock held by another process
   is skipped
3. --dry-run only counts
4. Once a container is deleted, its locks go on the next clean
"""

import fcntl
import os
import subprocess
from pathlib import Path

from support.helpers import (
    calculate_container_name,
    container_prefix,
    get_container_list,
    wait_for_incus_status,
    wait_for_specific_container_deletion,
)

LOCKS_DIR = Path.home() / ".coi" / "locks"


def _owner_gone(path, containers):
    """Replicates lockOwnerExists: a cleanup or publish lock names one
    container, a launch lock guards the slot family <key>-<slot>."""
    for suffix in (".cleanup.lock", ".publish.lock"):
        if path.name.endswith(suffix):
            return path.name[: -len(suffix)] not in containers
    key = path.name[: -len(".lock")]
    return not any(c.startswith(key + "-") for c in containers)


def _free_stale_lock_count():
    """Locks clean would remove now: owner gone and not held by anyone."""
    containers = set(get_container_list())
    count = 0
    for path in LOCKS_DIR.glob("*.lock"):
        if not _owner_gone(path, containers):
            continue
        with open(path, "r+b") as fd:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                continue
            fcntl.flock(fd, fcntl.LOCK_UN)
        count += 1
    return count


def test_clean_prunes_stale_locks(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that coi clean removes lock files of containers that no longer exist.

    Flow:
    1. Launch a container; write its launch, cleanup and publish locks, stale
       locks for absent containers, and one lock this process holds
    2. coi clean --dry-run counts the free stale locks and removes nothing
    3. coi clean --force removes them, keeps the live and the held ones
    4. Delete the container, release the held lock: the next clean removes
       all three
    """
    container_name = calculate_container_name(workspace_dir, 1)
    prefix = container_prefix()
    launch_key = container_name.rsplit("-", 1)[0]

    live_cleanup = LOCKS_DIR / f"{container_name}.cleanup.lock"
    live_publish = LOCKS_DIR / f"{container_name}.publish.lock"
    live_launch = LOCKS_DIR / f"{launch_key}.lock"
    stale_cleanup = LOCKS_DIR / f"{prefix}ffffffff-9.cleanup.lock"
    stale_publish = LOCKS_DIR / f"{prefix}ffffffff-9.publish.lock"
    stale_launch = LOCKS_DIR / f"{prefix}ffffffff.lock"
    busy = LOCKS_DIR / f"{prefix}cafebabe-1.cleanup.lock"
    mine = (
        live_cleanup,
        live_publish,
        live_launch,
        stale_cleanup,
        stale_publish,
        stale_launch,
        busy,
    )

    LOCKS_DIR.mkdir(parents=True, exist_ok=True)
    for path in mine:
        path.write_text("")

    # === Phase 1: Launch the live container ===

    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
    status = wait_for_incus_status(container_name, "RUNNING", timeout=60)
    assert status == "RUNNING", f"Container {container_name} should be RUNNING, saw {status!r}"

    # === Phase 2: Hold one stale lock so clean must skip it ===

    busy_fd = os.open(busy, os.O_RDWR)
    fcntl.flock(busy_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    try:
        # === Phase 3: Dry run counts the free stale locks, removes nothing ===

        expected = _free_stale_lock_count()
        result = subprocess.run(
            [coi_binary, "clean", "--dry-run"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, (
            f"coi clean --dry-run should succeed. stderr: {result.stderr}"
        )
        assert f"Would remove {expected} stale lock file(s)" in result.stdout, result.stdout
        for path in mine:
            assert path.exists(), f"the dry run removed {path.name}"

        # === Phase 4: Real clean removes the free stale locks only ===

        expected = _free_stale_lock_count()
        result = subprocess.run(
            [coi_binary, "clean", "--force"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"coi clean should succeed. stderr: {result.stderr}"
        assert f"Removed {expected} stale lock file(s)" in result.stdout, result.stdout
        assert not stale_cleanup.exists(), "the stale cleanup lock survived"
        assert not stale_publish.exists(), "the stale publish lock survived"
        assert not stale_launch.exists(), "the stale launch lock survived"
        for path in (live_cleanup, live_publish, live_launch, busy):
            assert path.exists(), f"clean removed {path.name} of a live or held container"

        # === Phase 5: After the container is gone, its locks go too ===

        result = subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"Container delete should succeed. stderr: {result.stderr}"
        wait_for_specific_container_deletion(container_name)
        fcntl.flock(busy_fd, fcntl.LOCK_UN)

        expected = _free_stale_lock_count()
        assert expected >= 4, "the released and orphaned locks should count as stale"
        result = subprocess.run(
            [coi_binary, "clean", "--force"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"coi clean should succeed. stderr: {result.stderr}"
        assert f"Removed {expected} stale lock file(s)" in result.stdout, result.stdout
        for path in (live_cleanup, live_publish, live_launch, busy):
            assert not path.exists(), f"{path.name} survived after its container went away"
    finally:
        fcntl.flock(busy_fd, fcntl.LOCK_UN)
        os.close(busy_fd)
        for path in mine:
            path.unlink(missing_ok=True)
