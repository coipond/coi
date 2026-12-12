"""
Test for scripts/check-e2e-argv.py - changed_test_files against a base ref.

Tests that:
1. Changed, added and renamed test files are returned; unchanged and deleted
   ones are not, even when a deleted file sits in the working tree again and
   the base branch changed a test file after the merge base
"""

BAD = 'subprocess.run([coi_binary, "shell", "--resume", sid])\n'


def test_changed_test_files(e2e_argv, git_repo):
    """
    Test the diff-mode file selection on a temp repo.

    Flow:
    1. Commit four test files, branch `base` there, change one on `base`
    2. On the work branch change one, delete one, rename one, add one, and
       re-create the deleted file in the working tree without committing
    3. Verify changed_test_files returns exactly changed, renamed and added
    """
    repo, git = git_repo
    tests = repo / "tests"
    (tests / "x").mkdir(parents=True)
    for name in ["keep.py", "change.py", "gone.py", "old.py"]:
        (tests / "x" / name).write_text(f"# {name}\n")
    git("add", "-A")
    git("commit", "-qm", "base")
    git("checkout", "-q", "-b", "base")
    (tests / "x" / "keep.py").write_text("# keep.py base-side change\n")
    git("add", "-A")
    git("commit", "-qm", "base-side")
    git("checkout", "-q", "work")
    (tests / "x" / "change.py").write_text(BAD)
    (tests / "x" / "old.py").rename(tests / "x" / "new.py")
    (tests / "x" / "added.py").write_text("# added.py\n")
    (tests / "x" / "gone.py").unlink()
    git("add", "-A")
    git("commit", "-qm", "work")
    (tests / "x" / "gone.py").write_text("# gone.py\n")

    files = e2e_argv.changed_test_files("base", repo)

    assert files == ["tests/x/added.py", "tests/x/change.py", "tests/x/new.py"]
