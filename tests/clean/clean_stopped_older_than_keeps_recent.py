"""
Test for coi clean - [clean] stopped_older_than keeps recently used containers.

Tests that:
1. A started-then-stopped container, its `incus copy` (a forensic copy) and a
   never-started `incus init` container are all listed by `coi clean
   --dry-run` without the setting
2. With [clean] stopped_older_than = "1h" (trusted config via COI_CONFIG)
   none of them is listed: Incus
   reports last_used_at as the Unix epoch for the copy and the never-started
   container, so coi ages them from created_at
"""

import os
import subprocess
import time

from support.helpers import calculate_container_name, wait_for_container_stopped


def _clean_dry_run(coi_binary, cwd, env=None):
    result = subprocess.run(
        [coi_binary, "clean", "--dry-run"],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=cwd,
        env=env,
    )
    assert result.returncode == 0, f"coi clean --dry-run should succeed. stderr: {result.stderr}"
    return result.stdout


def test_clean_stopped_older_than_keeps_recent(
    coi_binary, cleanup_containers, workspace_dir, tmp_path
):
    """
    Test that [clean] stopped_older_than keeps containers used within the limit.

    Flow:
    1. Launch and stop a container, copy it, init a second one
    2. coi clean --dry-run without the setting lists all three
    3. coi clean --dry-run with stopped_older_than = "1h" lists none
    4. Cleanup
    """
    used = calculate_container_name(workspace_dir, 1)
    never_started = calculate_container_name(workspace_dir, 2)
    copy = f"{used}-forensics-{int(time.time())}"

    try:
        # === Phase 1: Create the containers ===
        result = subprocess.run(
            [coi_binary, "container", "launch", "coi-default", used],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"
        result = subprocess.run(
            [coi_binary, "container", "stop", used],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"Container stop should succeed. stderr: {result.stderr}"
        stopped, last = wait_for_container_stopped(coi_binary, used)
        assert stopped, f"Container should stop. last: {last}"

        for args in (["copy", used, copy], ["init", "coi-default", never_started]):
            result = subprocess.run(
                ["incus", *args],
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert result.returncode == 0, (
                f"incus {args[0]} should succeed. stderr: {result.stderr}"
            )

        # === Phase 2: Without the setting all three are listed ===
        plain_dir = tmp_path / "plain"
        plain_dir.mkdir()
        out = _clean_dry_run(coi_binary, plain_dir)
        for name in (used, copy, never_started):
            assert f"  - {name}\n" in out, (
                f"{name} should be listed without the setting. stdout:\n{out}"
            )

        # === Phase 3: With stopped_older_than = "1h" none is listed ===
        config = tmp_path / "coi-config.toml"
        config.write_text('[clean]\nstopped_older_than = "1h"\n')
        out = _clean_dry_run(coi_binary, plain_dir, {**os.environ, "COI_CONFIG": str(config)})
        for name in (used, copy, never_started):
            assert f"  - {name}\n" not in out, (
                f"{name} was used within 1h and should be kept. stdout:\n{out}"
            )
    finally:
        # === Cleanup ===
        for name in (used, copy, never_started):
            subprocess.run(
                [coi_binary, "container", "delete", name, "--force"],
                capture_output=True,
                timeout=60,
            )
