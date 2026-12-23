"""
Test for coi container exists/running and coi image exists - exit code.

A failed Incus check in these commands used to exit 1, the same code as a
"no" answer, so a script could not tell a failed check from a missing
container or image (#1318, #1361). The check must exit 3 (incus
unavailable) when Incus cannot answer, and keep exiting 1 for a real "no".

Tests that:
1. With Incus reachable, an unknown container or image exits 1
2. With no incus on PATH, each check exits 3 and names the failed check
"""

import subprocess

from support.helpers import container_prefix, run_without_incus


def test_exists_checks_exit_3_when_incus_check_fails(coi_binary, tmp_path, workspace_dir):
    """
    Flow:
    1. Run each check on a name that cannot exist, with incus available
    2. Verify each exits 1 (the "no" answer)
    3. Run each check again with no incus on PATH
    4. Verify each exits 3 and says the check failed
    """
    missing_container = f"{container_prefix()}does-not-exist-9c1f2a"
    missing_image = "no-such-image-9c1f2a"
    checks = [
        (["container", "exists", missing_container], "container"),
        (["container", "running", missing_container], "container"),
        (["image", "exists", missing_image], "image"),
    ]

    # === Phase 1: with Incus, an unknown name is a "no" answer (exit 1) ===
    for args, _ in checks:
        result = subprocess.run(
            [coi_binary, *args],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=workspace_dir,
        )
        output = result.stderr + result.stdout
        assert result.returncode == 1, (
            f"coi {' '.join(args)} with incus should exit 1 (no such name), "
            f"got {result.returncode}. Output:\n{output}"
        )

    # === Phase 2: without incus the failed check exits 3, not the "no" 1 ===
    for args, subject in checks:
        result = run_without_incus(coi_binary, args, tmp_path, workspace_dir)
        output = result.stderr + result.stdout
        assert result.returncode == 3, (
            f"coi {' '.join(args)} without incus should exit 3 (failed check, "
            f"not the 'no' 1), got {result.returncode}. Output:\n{output}"
        )
        assert f"failed to check {subject}: incus is unavailable" in output, (
            f"coi {' '.join(args)} should say the {subject} check failed. Output:\n{output}"
        )
