"""
Test for coi image info --format json - JSON output from the Incus API.

Tests that:
1. `coi image info <alias> --format json` prints valid JSON for an existing image
2. `--json` prints the same JSON
"""

import json
import subprocess


def test_image_info_json_format(coi_binary):
    """
    Test image info with JSON format.

    Flow:
    1. Run coi image info coi-default --format json
    2. Verify the output is valid JSON holding the fingerprint
    3. Verify --json prints the same output

    Note: This test assumes the coi image has been built.
    """
    # === Phase 1: Image info in JSON format ===

    fmt = subprocess.run(
        [coi_binary, "image", "info", "coi-default", "--format", "json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert fmt.returncode == 0, f"image info --format json should succeed. stderr: {fmt.stderr}"

    # === Phase 2: Verify valid JSON ===

    image = json.loads(fmt.stdout)
    assert image.get("fingerprint"), f"JSON should hold the fingerprint. Got: {image}"

    # === Phase 3: --json prints the same output ===

    alias = subprocess.run(
        [coi_binary, "image", "info", "coi-default", "--json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert alias.returncode == 0, f"image info --json should succeed. stderr: {alias.stderr}"
    assert alias.stdout == fmt.stdout, "--json must print the same JSON as --format json"
