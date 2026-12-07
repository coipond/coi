"""
Test for scripts/check-ci-coverage.py - an allow-list line for a deleted file.

Tests that:
1. check_one_test_per_file fails when the allow-list names a file that does
   not exist
"""


def test_listed_missing_file_fails(ci_coverage, make_repo):
    """
    Test that a listed file that does not exist is reported.

    Flow:
    1. Write a one-test file and list another path
    2. Verify the error asks to remove the line
    """
    repo = make_repo({"tests/x/one.py": 1}, ["tests/x/gone.py"])

    errors = ci_coverage.check_one_test_per_file(repo, ["tests/x/one.py"])

    assert errors == [
        "tests/x/gone.py: no such test file; remove it from scripts/multi-test-files.txt"
    ]
