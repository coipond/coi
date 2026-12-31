"""
Test for coi build - the build container runs under the [network] policy.

Tests that:
1. A build under `[network] mode = "restricted"` reaches public HTTPS but not
   a private network or the cloud metadata endpoint, each refused at once
2. Once the build ends the host's nft ruleset holds no rule of that build
   container: neither its boot, isolation, hairpin or IPv6 chain, nor the
   forward rules keyed on its address
"""

import re
import subprocess

import pytest

from support.helpers import write_trusted_coi_config

BUILD_IMAGE = "coi-test-restricted-build"
PROFILE = "restricted-build"
# The container every coi build runs in (image.BuildContainer).
BUILD_CONTAINER = "coi-build"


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


def test_restricted_build_blocks_private_and_metadata(coi_binary, tmp_path):
    """
    Flow:
    1. Skip unless nft is readable without a password and coi-default exists
    2. Trusted config pins [network] mode = "restricted"; a profile builds a
       custom image whose script fetches a public URL, prints its own address,
       and tries a private and a metadata address
    3. `coi build --profile` succeeds: the public URL answered and each blocked
       address was refused at once (curl exit 7)
    4. The host ruleset holds no rule of that build container left behind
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
if ! command -v curl >/dev/null 2>&1; then
    apt-get update -qq >/dev/null && apt-get install -y -qq curl >/dev/null
fi
if curl -fsS -o /dev/null --max-time 30 https://example.com; then
    echo "public https ok"
else
    echo "public https failed"
    exit 1
fi
echo "build ip $(ip -4 addr show eth0 | awk '/inet /{print $2; exit}')"
for target in http://10.0.0.1/ http://192.168.1.1/ http://169.254.169.254/latest/meta-data/; do
    curl -s -o /dev/null --connect-timeout 5 "$target"
    rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "reachable: $target"
        exit 1
    fi
    if [ "$rc" -ne 7 ]; then
        echo "unexpected exit $rc for $target"
        exit 1
    fi
    echo "blocked ($rc): $target"
done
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
    for target in ("10.0.0.1", "192.168.1.1", "169.254.169.254"):
        assert f"blocked (7): http://{target}" in output, (
            f"{target} was not refused at once: {output}"
        )

    ruleset = _host_ruleset()
    assert ruleset is not None, "nft became unreadable mid-test"
    lease = re.search(r"build ip (\d+\.\d+\.\d+\.\d+)/", output)
    assert lease is not None, f"the build did not report its address: {output}"
    ip = lease.group(1)
    # Every rule of the build names it exactly: as a chain declaration or as a
    # quoted comment. A bare substring would also match another container whose
    # name or address merely starts the same way (coi-10.0.0.2 in coi-10.0.0.23).
    # The forward rules are keyed on the build's address, so a leak would name
    # whatever container gets that address next.
    names = [
        f"coi-boot-{BUILD_CONTAINER}",
        f"coi-iso-{BUILD_CONTAINER}",
        f"coi-hp-{BUILD_CONTAINER}",
        f"coi6-{BUILD_CONTAINER}",
        f"coi-{ip}",
    ]
    markers = [rendered for name in names for rendered in (f'"{name}"', f"chain {name} {{")]
    leaked = [line for line in ruleset.splitlines() if any(m in line for m in markers)]
    assert not leaked, "the build left rules behind:\n" + "\n".join(leaked)

    subprocess.run([coi_binary, "image", "delete", BUILD_IMAGE], check=False, capture_output=True)
