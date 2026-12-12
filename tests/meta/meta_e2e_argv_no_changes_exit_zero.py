"""
Test for scripts/check-e2e-argv.py - a diff with no changed tests.

Tests that:
1. Diff mode with no changed test files prints the notice and exits 0
"""


def test_no_changes_exit_zero(e2e_argv, coi_binary, git_repo, monkeypatch, capsys):
    """
    Test the empty-diff result.

    Flow:
    1. Commit a non-test file in the temp repo
    2. Run main in diff mode against HEAD
    3. Verify the notice is printed and main exits 0
    """
    repo, git = git_repo
    (repo / "README").write_text("x\n")
    git("add", "-A")
    git("commit", "-qm", "docs only")
    monkeypatch.chdir(repo)

    assert e2e_argv.main(["--coi", str(coi_binary), "--base", "HEAD"]) == 0
    assert "no changed e2e tests" in capsys.readouterr().out
