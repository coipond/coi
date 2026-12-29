"""
Test for coi container info on a nonexistent container - JSON mode matches text mode.

Tests that:
1. An unknown name fails in text mode
2. `--format json` ends with the same error and exit code and prints
   nothing on stdout
"""

import subprocess

UNKNOWN_NAME = "coi-t-no-such-container"


def test_container_info_nonexistent_container(coi_binary):
    """
    Test that an unknown name fails the same way in both modes.

    Flow:
    1. Run coi container info <unknown> in text mode
    2. Run the same with --format json
    3. Verify both fail with the same error and exit code, and the JSON run
       printed nothing on stdout
    """
    # === Phase 1: Text mode fails ===

    text = subprocess.run(
        [coi_binary, "container", "info", UNKNOWN_NAME],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert text.returncode != 0, "an unknown name must fail in text mode"

    # === Phase 2: JSON mode ends the same way ===

    js = subprocess.run(
        [coi_binary, "container", "info", UNKNOWN_NAME, "--format", "json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert js.returncode == text.returncode, (
        f"JSON mode exit code {js.returncode} differs from text mode {text.returncode}"
    )
    assert js.stderr == text.stderr, (
        f"JSON mode error differs from text mode:\njson: {js.stderr}\ntext: {text.stderr}"
    )
    assert js.stdout == "", f"stdout must hold only JSON; on failure got: {js.stdout!r}"
