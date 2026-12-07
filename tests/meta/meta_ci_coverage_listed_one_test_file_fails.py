"""
Test for scripts/check-ci-coverage.py - an allow-list line for a split file.

Tests that:
1. check_one_test_per_file fails when the allow-list names a file that holds
   one test, so the list shrinks as files are split
"""


def test_listed_one_test_file_fails(ci_coverage, make_repo):
    """
    Test that a listed one-test file is reported as a stale line.

    Flow:
    1. Write a one-test file and list it
    2. Verify the error asks to remove the line
    """
    repo = make_repo({"tests/x/one.py": 1}, ["tests/x/one.py"])

    errors = ci_coverage.check_one_test_per_file(repo, ["tests/x/one.py"])

    assert errors == ["tests/x/one.py: holds 1 test; remove it from scripts/multi-test-files.txt"]
