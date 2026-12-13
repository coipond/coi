"""
Test for scripts/check-e2e-argv.py - the paths select_test_files keeps.

Tests that:
1. select_test_files keeps a test file under tests/ and drops the
   tests/support/ helpers, tests/meta/, conftest.py, non-Python paths, paths
   outside tests/, and files missing from the working tree
"""

PATHS = [
    "tests/x/a.py",
    "tests/support/helpers.py",
    "tests/meta/x.py",
    "tests/conftest.py",
    "scripts/x.py",
    "tests/x/README.md",
    "tests/x/gone.py",
]


def test_select_files(e2e_argv, tmp_path, monkeypatch):
    """
    Test that only a collectable test file survives selection.

    Flow:
    1. Create a repo-shaped tree, every listed path but the missing one
    2. Verify select_test_files keeps only tests/x/a.py
    """
    for rel in PATHS:
        if rel == "tests/x/gone.py":
            continue
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("")
    monkeypatch.chdir(tmp_path)

    assert e2e_argv.select_test_files(PATHS) == ["tests/x/a.py"]
