"""
Test for coi image info on a nonexistent alias - JSON mode matches text mode.

Tests that:
1. An unknown alias fails in text mode
2. `--format json` ends with the same error and exit code and prints
   nothing on stdout
"""

import subprocess

UNKNOWN_ALIAS = "coi-t-no-such-image"


def test_image_info_nonexistent_alias(coi_binary):
    """
    Test that an unknown alias fails the same way in both modes.

    Flow:
    1. Run coi image info <unknown> in text mode
    2. Run the same with --format json
    3. Verify both fail with the same error and exit code, and the JSON run
       printed nothing on stdout
    """
    # === Phase 1: Text mode fails ===

    text = subprocess.run(
        [coi_binary, "image", "info", UNKNOWN_ALIAS],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert text.returncode != 0, "an unknown alias must fail in text mode"

    # === Phase 2: JSON mode ends the same way ===

    js = subprocess.run(
        [coi_binary, "image", "info", UNKNOWN_ALIAS, "--format", "json"],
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
