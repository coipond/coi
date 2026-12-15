"""
Meta test for full installation process.

This test acts as a smoke test for the entire installation workflow:
1. Launch a fresh Ubuntu 24.04 container
2. Install Incus inside it (nested Incus)
3. Follow the README installation steps
4. Build the coi binary
5. Verify coi --help works
6. Verify basic coi commands work

This validates the complete setup process from scratch.

Note: This test requires nested Incus support and takes longer to run.
"""

import os
import re
import shlex
import subprocess
import time
from pathlib import Path

import pytest

from support.helpers import container_prefix

BUILD_SH = Path(__file__).resolve().parents[2] / "profiles" / "default" / "build.sh"

# Cap for one apt try: a healthy try without a mirror takes about 3 minutes on
# a slow machine.
APT_TRY_TIMEOUT_SEC = 240
# Shorter than build.sh's default so a mirror fallback fits in one try.
APT_MIRROR_TIMEOUT_SEC = 60


def build_sh_functions(*names):
    """Return the named shell functions from the image build script."""
    text = BUILD_SH.read_text()
    return "\n".join(
        re.search(rf"^{name}\(\) {{\n.*?^}}$", text, re.MULTILINE | re.DOTALL).group(0)
        for name in names
    )


@pytest.fixture(scope="module")
def meta_container():
    """
    Launch a fresh Ubuntu container to test the installation process.

    This validates that the README installation steps work correctly
    and produce a functioning coi binary.
    """
    container_name = f"{container_prefix()}meta-test"

    # Clean up any existing test container
    subprocess.run(
        ["incus", "delete", container_name, "--force"],
        capture_output=True,
        check=False,
    )

    # Launch fresh Ubuntu 24.04 container
    result = subprocess.run(
        [
            "incus",
            "launch",
            "images:ubuntu/24.04",
            container_name,
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )

    if result.returncode != 0:
        pytest.skip(f"Failed to launch meta container: {result.stderr}")

    # Wait for container to be ready
    time.sleep(10)

    yield container_name

    # Cleanup
    subprocess.run(
        ["incus", "delete", container_name, "--force"],
        capture_output=True,
        check=False,
    )


def exec_in_container(container_name, command, timeout=300, check=False):
    """Execute command in meta container and return result.

    check defaults to False so callers' assertions (which include stderr) produce
    a readable failure message instead of a bare CalledProcessError that hides
    the in-container output.
    """
    result = subprocess.run(
        ["incus", "exec", container_name, "--", "bash", "-c", command],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )
    return result


def test_full_installation_process(meta_container, coi_binary):
    """
    Test the complete installation process from README.

    This is a smoke test that validates:
    1. System dependencies can be installed
    2. Go can be installed
    3. Repository can be cloned
    4. coi binary can be built from source
    5. coi --help works
    6. coi version works

    This does NOT test Incus functionality - it only validates the
    build process and that the binary executes correctly.
    """
    container_name = meta_container

    # Phase 1: Install system dependencies
    # Retry apt-get operations to handle transient network issues in CI. A
    # stalled apt hangs instead of failing.
    max_retries = 3
    last_error = None
    apt_env = ""
    if os.environ.get("COI_APT_MIRROR"):
        apt_env = (
            f"COI_APT_MIRROR={shlex.quote(os.environ['COI_APT_MIRROR'])} "
            f"COI_APT_MIRROR_TIMEOUT={APT_MIRROR_TIMEOUT_SEC} "
        )
    apt_functions = build_sh_functions(
        "log",
        "configure_network_ipv4",
        "configure_apt_mirror",
        "restore_default_apt_sources",
        "apt_get",
    )
    script = f"""
        set -e
        {apt_functions}
        configure_network_ipv4
        configure_apt_mirror

        # dpkg and apt_get's own timeout run outside this try's process group,
        # so killing an earlier try can leave them running with the apt lock
        # held, or dpkg half-configured if it died.
        while pgrep -x 'dpkg|apt-get' >/dev/null; do sleep 1; done
        dpkg --configure -a

        # Wait for DNS to be ready. Not ping: Azure runners drop ICMP, so each
        # ping waits 10 s for a reply and the loop outlasts the try.
        for i in {{1..30}}; do
            if timeout 5 getent hosts archive.ubuntu.com >/dev/null; then
                break
            fi
            sleep 1
        done

        apt_get update -qq

        # Install packages
        # pkg-config is required by the Makefile's check-deps preflight
        # (coi links libsystemd via cgo, which needs pkg-config + libsystemd-dev).
        apt_get install -y -qq \\
            curl wget git ca-certificates gnupg build-essential pkg-config libsystemd-dev

        echo "System dependencies installed"
        """
    command = f"{apt_env}timeout -k 10 {APT_TRY_TIMEOUT_SEC} bash -c {shlex.quote(script)}"

    for attempt in range(max_retries):
        try:
            result = exec_in_container(
                container_name,
                command,
                timeout=APT_TRY_TIMEOUT_SEC + 30,
                check=False,
            )
            if result.returncode == 0:
                break
            last_error = result.stderr
            if result.returncode == 124:
                last_error = f"timed out after {APT_TRY_TIMEOUT_SEC}s: {last_error}"
        except subprocess.TimeoutExpired as e:
            result = None
            last_error = f"incus exec timed out after {e.timeout}s"

        if attempt < max_retries - 1:
            print(f"apt-get attempt {attempt + 1} failed, retrying: {last_error}")
            time.sleep(10)  # Wait before retry

    assert result is not None and result.returncode == 0, (
        f"Failed to install dependencies after {max_retries} attempts: {last_error}"
    )

    # Phase 2: Install Go. Use the latest stable release rather than a pinned
    # version: the repo's go.mod sets a minimum (currently `go 1.26.0`) and a
    # too-old pinned Go fails the build deterministically with "go.mod requires
    # go >= ...". Fetching latest keeps this smoke test correct across future
    # go.mod bumps; fall back to a known-good version if go.dev is unreachable.
    result = exec_in_container(
        container_name,
        """
        set -e
        GO_VERSION="$(wget -qO- https://go.dev/VERSION?m=text | head -1 | sed 's/^go//')"
        case "$GO_VERSION" in
            [0-9]*) : ;;                 # looks like a version
            *) GO_VERSION="1.27.4" ;;    # fallback if the lookup failed
        esac
        echo "Installing Go ${GO_VERSION}"
        wget -q https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz
        rm -rf /usr/local/go
        tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz
        rm go${GO_VERSION}.linux-amd64.tar.gz
        echo 'export PATH=$PATH:/usr/local/go/bin' >> /root/.bashrc
        /usr/local/go/bin/go version
        """,
        timeout=300,
    )
    assert result.returncode == 0, (
        f"Failed to install Go: stdout={result.stdout} stderr={result.stderr}"
    )
    assert "go version" in result.stdout, "Go installation verification failed"

    # Phase 3: Clone repository and build coi
    # In CI, build the commit under test: GITHUB_SHA (for a pull request the
    # merge commit, which the base repo serves for fork PRs too). Going by
    # GITHUB_HEAD_REF alone built the default branch for every fork PR, since
    # a fork's branch does not exist in the base repo. The branch and then the
    # default branch remain fallbacks when the commit cannot be fetched.
    github_sha = os.environ.get("GITHUB_SHA", "")
    github_branch = os.environ.get("GITHUB_HEAD_REF", "")
    github_repo = os.environ.get("GITHUB_REPOSITORY", "coipond/coi")
    github_server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repo_url = shlex.quote(f"{github_server}/{github_repo}.git")

    clone_script = f"git clone {repo_url}"
    if github_branch:
        branch = shlex.quote(github_branch)
        clone_script = f"""
        if git clone -b {branch} {repo_url} 2>/dev/null; then
            echo "Cloned branch {branch}"
        else
            echo "Branch {branch} not found, cloning default branch"
            git clone {repo_url}
        fi
        """
    if github_sha:
        sha = shlex.quote(github_sha)
        clone_script += f"""
        if git -C coi fetch -q origin {sha} && git -C coi checkout -q --detach FETCH_HEAD; then
            echo "Checked out commit under test {sha}"
        else
            echo "Commit {sha} not fetchable, building the clone as is"
        fi
        """

    result = exec_in_container(
        container_name,
        f"""
        set -e
        cd /root
        # --reruns keeps the module's container, so drop an earlier try's clone.
        rm -rf coi
        {clone_script}
        cd coi
        export PATH=$PATH:/usr/local/go/bin
        make build
        ./coi version
        """,
        timeout=300,
    )
    assert result.returncode == 0, (
        f"Failed to build coi: stdout={result.stdout} stderr={result.stderr}"
    )
    assert "Coi (Code on Incus) v" in result.stdout, "coi version check failed"

    # Phase 4: Test coi --help
    result = exec_in_container(
        container_name,
        """
        cd /root/coi
        ./coi --help
        """,
        timeout=30,
    )
    assert result.returncode == 0, f"coi --help failed: {result.stderr}"
    assert "Coi (Code on Incus) is a CLI tool" in result.stdout, (
        "coi help output missing expected text"
    )
    assert "Available Commands:" in result.stdout, "coi help missing commands section"

    # Phase 5: Test coi basic commands
    result = exec_in_container(
        container_name,
        """
        cd /root/coi
        ./coi image list --help
        ./coi list --help
        ./coi shell --help
        echo "Basic commands work"
        """,
        timeout=30,
    )
    assert result.returncode == 0, f"Basic coi commands failed: {result.stderr}"


def test_installation_with_prebuilt_binary(meta_container, coi_binary):
    """
    Test installation using pre-built binary (simpler workflow).

    This tests the path where users download a pre-built binary
    instead of building from source. No Incus installation needed,
    just validates the binary executes correctly.

    Flow:
    1. Copy pre-built coi binary into container
    2. Test coi --help works
    3. Test coi version works
    """
    container_name = meta_container

    # Push pre-built binary to container
    result = subprocess.run(
        ["incus", "file", "push", coi_binary, f"{container_name}/usr/local/bin/coi"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"Failed to push binary: {result.stderr}"

    # Make executable and test
    result = exec_in_container(
        container_name,
        """
        chmod +x /usr/local/bin/coi
        coi --help
        coi version
        """,
        timeout=30,
    )
    assert result.returncode == 0, f"Pre-built binary test failed: {result.stderr}"
    assert "Coi (Code on Incus)" in result.stdout, "coi binary not working correctly"
