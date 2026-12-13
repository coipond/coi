"""
Test for scripts/check-e2e-argv.py - diff mode from a subdirectory.

Tests that:
1. Diff mode finds the changed tests when run from a subdirectory of the repo
"""

BAD = 'subprocess.run([coi_binary, "shell", "--resume", sid])\n'


def test_subdir_diff_mode(e2e_argv, coi_binary, git_repo, monkeypatch):
    """
    Test that git paths resolve against the repo root, not the cwd.

    Flow:
    1. Commit a good test, branch `base`, commit a test with the --resume trap
    2. chdir into tests/ and run main in diff mode against base
    3. Verify main exits 1 - the bad test was found and checked
    """
    repo, git = git_repo
    tests = repo / "tests"
    (tests / "x").mkdir(parents=True)
    (tests / "x" / "good.py").write_text('subprocess.run([coi_binary, "list", "--all"])\n')
    git("add", "-A")
    git("commit", "-qm", "base")
    git("checkout", "-q", "-b", "feature")
    (tests / "x" / "bad.py").write_text(BAD)
    git("add", "-A")
    git("commit", "-qm", "bad test")
    monkeypatch.chdir(tests)

    assert e2e_argv.main(["--coi", str(coi_binary), "--base", "work"]) == 1
