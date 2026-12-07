"""
Test for scripts/check-ci-coverage.py - a multi-test file missing from the allow-list.

Tests that:
1. check_one_test_per_file fails a file with two tests that the allow-list does
   not name, with an empty allow-list and with no allow-list file
"""

import pytest


@pytest.mark.parametrize("allowed", [[], None], ids=["empty allow-list", "no allow-list"])
def test_unlisted_multi_test_file_fails(ci_coverage, make_repo, allowed):
    """
    Test that an unlisted file with two tests is reported.

    Flow:
    1. Write a two-test file and the allow-list
    2. Verify the error names the file and its test count
    """
    repo = make_repo({"tests/x/two.py": 2}, allowed)

    errors = ci_coverage.check_one_test_per_file(repo, ["tests/x/two.py"])

    assert errors == ["tests/x/two.py: 2 tests; split it into one file per test"]
