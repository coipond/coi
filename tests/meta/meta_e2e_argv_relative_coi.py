"""
Test for scripts/check-e2e-argv.py - a relative --coi path.

Tests that:
1. main resolves --coi against the caller's cwd, not the per-command temp cwd
"""


def test_relative_coi(e2e_argv, tmp_path, monkeypatch):
    """
    Test main with --coi given as a path relative to the cwd.

    Flow:
    1. Write a passing test file and a fake coi under a temp dir
    2. Run main from that dir with --coi as a bare relative path
    3. Verify main exits 0 - the binary was found despite the temp run cwd
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin" / "coi"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    (tmp_path / "tests" / "x").mkdir(parents=True)
    (tmp_path / "tests" / "x" / "good.py").write_text('subprocess.run([coi_binary, "list"])\n')

    assert e2e_argv.main(["--coi", "bin/coi", "tests/x/good.py"]) == 0
