"""
The image build container runs under the [network] policy.

`coi build` used to give the build container an open network path whatever the
config said. Under `mode = "restricted"` the build must still reach the public
internet — a build that cannot download packages is useless — but not the cloud
metadata endpoint, and its firewall rules must be gone once the build ends.

Tests:
- a restricted build reaches public HTTPS and not 169.254.169.254
- the host ruleset holds no coi-build rules after the build
"""

import subprocess

import pytest

from support.helpers import write_trusted_coi_config

BUILD_IMAGE = "coi-test-restricted-build"
PROFILE = "restricted-build"


def _host_ruleset():
    """The host's nft ruleset, or None when nft cannot be read without a
    password (the policy is then not enforceable, so there is nothing to
    test)."""
    result = subprocess.run(
        ["sudo", "-n", "nft", "list", "ruleset"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.stdout if result.returncode == 0 else None


def test_restricted_build_reaches_public_not_metadata(coi_binary, tmp_path):
    """
    Flow:
    1. Skip unless nft is readable without a password and coi-default exists
    2. Trusted config sets [network] mode = "restricted"; a profile builds a
       custom image whose script fetches a public URL and the metadata address
    3. `coi build --profile` succeeds: the public URL answered, the metadata
       address did not
    4. The host ruleset holds no coi-build rules left over from the build
    """
    if _host_ruleset() is None:
        pytest.skip("nft is not readable without a password")
    exists = subprocess.run([coi_binary, "image", "exists", "coi-default"], capture_output=True)
    if exists.returncode != 0:
        pytest.skip("coi-default image not built")

    # The CI's own config runs open; pin restricted in trusted scope.
    env = write_trusted_coi_config('[network]\nmode = "restricted"\n')
    subprocess.run([coi_binary, "image", "delete", BUILD_IMAGE], check=False, capture_output=True)

    profile_dir = tmp_path / ".coi" / "profiles" / PROFILE
    profile_dir.mkdir(parents=True)
    (profile_dir / "config.toml").write_text(
        f'[container]\nimage = "{BUILD_IMAGE}"\n\n[container.build]\nscript = "build.sh"\n'
    )
    (profile_dir / "build.sh").write_text(
        """#!/bin/bash
set -u
if curl -fsS -o /dev/null --max-time 30 https://example.com; then
    echo "public https ok"
else
    echo "public https failed"
    exit 1
fi
curl -s -o /dev/null --connect-timeout 5 http://169.254.169.254/latest/meta-data/
rc=$?
if [ "$rc" -eq 0 ]; then
    echo "metadata endpoint reachable"
    exit 1
fi
echo "metadata blocked (curl exit $rc)"
"""
    )

    result = subprocess.run(
        [coi_binary, "build", "--profile", PROFILE],
        capture_output=True,
        text=True,
        timeout=600,
        cwd=str(tmp_path),
        env=env,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"restricted build failed: {output}"
    assert "public https ok" in output, f"the build could not reach the public internet: {output}"
    assert "metadata blocked" in output, f"the metadata block did not hold: {output}"

    ruleset = _host_ruleset()
    assert ruleset is not None, "nft became unreadable mid-test"
    assert "coi-build" not in ruleset, "the build left its firewall rules behind:\n" + "\n".join(
        line for line in ruleset.splitlines() if "coi-build" in line
    )

    subprocess.run([coi_binary, "image", "delete", BUILD_IMAGE], check=False, capture_output=True)
