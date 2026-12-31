"""Fixtures for tests/meta."""

import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

NFT_STUB_SCRIPT = """\
#!/bin/sh
case "$NFT_STUB_MODE" in
  fail) echo "Error: Operation not permitted" >&2; exit 1;;
  enoent) echo "Error: No such file or directory" >&2; exit 1;;
  appears)
    if [ ! -e "$NFT_STUB_SEEN" ]; then
      : > "$NFT_STUB_SEEN"
      echo "Error: No such file or directory" >&2
      exit 1
    fi
    cat "$NFT_STUB_RULES"
    ;;
  *) cat "$NFT_STUB_RULES" ;;
esac
"""

NFT_FORWARD_RULES = """\
table ip coi {
\tchain forward {
\t\ttype filter hook forward priority 0; policy accept;
\t\tip saddr 10.0.0.1 accept comment "coi-10.0.0.1" # handle 5
\t\tip saddr 10.0.0.10 ip daddr 169.254.0.0/16 reject comment "coi-10.0.0.10" # handle 6
\t\tip saddr 10.0.0.10 accept comment "coi-10.0.0.10" # handle 7
\t}
}
"""


@pytest.fixture
def nft_stub(tmp_path, monkeypatch):
    """Put a stub `sudo` on PATH so the nft readers run without nft or root.

    `set_mode(mode)` selects the answer: "rules" lists a canned forward chain
    (10.0.0.1 has one rule, 10.0.0.10 two), "fail" is a generic nft error,
    "enoent" reports the chain missing, "appears" reports it missing on the
    first listing and lists the rules after."""

    def set_mode(mode):
        monkeypatch.setenv("NFT_STUB_MODE", mode)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    sudo = bin_dir / "sudo"
    sudo.write_text(NFT_STUB_SCRIPT)
    sudo.chmod(0o755)
    rules = tmp_path / "forward.txt"
    rules.write_text(NFT_FORWARD_RULES)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("NFT_STUB_RULES", str(rules))
    monkeypatch.setenv("NFT_STUB_SEEN", str(tmp_path / "seen"))
    set_mode("rules")
    return set_mode


def load_script(filename, module_name):
    """Load a script from scripts/, whose hyphenated name blocks a plain import."""
    path = REPO_ROOT / "scripts" / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def ci_coverage():
    """Load scripts/check-ci-coverage.py."""
    return load_script("check-ci-coverage.py", "check_ci_coverage")


@pytest.fixture(scope="session")
def e2e_argv():
    """Load scripts/check-e2e-argv.py."""
    return load_script("check-e2e-argv.py", "check_e2e_argv")


@pytest.fixture
def argv_sandbox(tmp_path, e2e_argv):
    """Return (env, cwd) for parse runs: failing incus and sudo stubs, empty HOME and cwd."""
    stubs = tmp_path / "stubs"
    e2e_argv.write_stubs(stubs)
    home = tmp_path / "home"
    home.mkdir()
    cwd = tmp_path / "ws"
    cwd.mkdir()
    return e2e_argv.stub_env(stubs, home), str(cwd)


@pytest.fixture
def git_repo(tmp_path):
    """Return (repo_dir, git) for a temp git repo with hooks and global config off.

    `git(*args)` runs git in the repo with a throwaway identity and raises on
    failure.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}

    def git(*args):
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
            cwd=repo,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )

    git("init", "-q", "-b", "work")
    return repo, git


@pytest.fixture
def make_repo(tmp_path, ci_coverage):
    """Return a writer that builds a temp repo for check_one_test_per_file.

    `files` maps a test file path to the number of tests to put in it;
    `allowed` lists the allow-list lines, or None to write no allow-list.
    """

    def write(files, allowed):
        for rel, count in files.items():
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("".join(f"def test_{i}():\n    pass\n\n\n" for i in range(count)))
        if allowed is not None:
            allow_file = tmp_path / ci_coverage.MULTI_TEST_ALLOWLIST
            allow_file.parent.mkdir(parents=True)
            allow_file.write_text("# comment\n" + "".join(f"{line}\n" for line in allowed))
        return tmp_path

    return write
