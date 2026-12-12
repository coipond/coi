"""
Test for scripts/check-e2e-argv.py - bad input gives a one-line error.

Tests that:
1. A --coi path that is not an executable file exits 1 with an error line
2. A --base ref git cannot resolve exits 1 with an error line
"""


def test_main_errors(e2e_argv, coi_binary, git_repo, monkeypatch, capsys):
    """
    Test main's error paths for a missing binary and a bad base ref.

    Flow:
    1. Run main with --coi pointing at a missing file
    2. Run main from the temp repo with an unresolvable --base
    3. Verify each returns 1 and prints one error line, no traceback
    """
    repo, git = git_repo
    (repo / "f.txt").write_text("x\n")
    git("add", "-A")
    git("commit", "-qm", "init")

    assert e2e_argv.main(["--coi", str(repo / "nope"), "tests/x/a.py"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("error:") and "Traceback" not in out

    monkeypatch.chdir(repo)
    assert e2e_argv.main(["--coi", str(coi_binary), "--base", "origin/nope"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("error:") and "Traceback" not in out
