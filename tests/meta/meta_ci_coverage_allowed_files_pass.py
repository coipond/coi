"""
Test for scripts/check-ci-coverage.py - files the one-test-per-file check accepts.

Tests that:
1. check_one_test_per_file passes an unlisted one-test file and a listed
   multi-test file
"""

import pytest


@pytest.mark.parametrize(
    "files,allowed",
    [({"tests/x/one.py": 1}, []), ({"tests/x/two.py": 2}, ["tests/x/two.py"])],
    ids=["unlisted one-test file", "listed multi-test file"],
)
def test_allowed_files_pass(ci_coverage, make_repo, files, allowed):
    """
    Test that a file following the rule, or listed, gives no error.

    Flow:
    1. Write the test file and the allow-list
    2. Verify check_one_test_per_file returns no errors
    """
    repo = make_repo(files, allowed)

    assert ci_coverage.check_one_test_per_file(repo, sorted(files)) == []
