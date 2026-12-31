"""
coi health finds nft when sbin is not on the caller's PATH (#1370).

On Debian a regular user's PATH has no /usr/sbin or /sbin, although
`sudo nft` works through sudo's own secure_path. coi looked nft up on the
caller's PATH only and reported it as not installed.

Tests that, with Debian's PATH, coi health reports nft as installed.
"""

import json
import os
import subprocess

from support.helpers import without_sbin_on_path


def test_health_finds_nft_outside_path(coi_binary):
    env, coi = without_sbin_on_path(os.environ, coi_binary)
    result = subprocess.run(
        [coi, "health", "--format", "json"],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    nft = json.loads(result.stdout)["checks"]["nft"]
    assert nft["details"]["nft_installed"] is True, f"nft not found without sbin on PATH: {nft}"
    assert "not installed" not in nft["message"], nft
