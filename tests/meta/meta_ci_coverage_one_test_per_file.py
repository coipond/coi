"""
Test for scripts/check-ci-coverage.py - the one-test-per-file check.

Tests that:
1. check_one_test_per_file fails a multi-test file missing from the allow-list,
   and an allow-list line naming a one-test file or no file, and passes the rest
"""

import pytest

ONE_TEST = "def test_a():\n    pass\n"
TWO_TESTS = ONE_TEST + "\n\ndef test_b():\n    pass\n"

CHECK_CASES = {
    "one-test file, empty allow-list": ({"tests/x/one.py": ONE_TEST}, [], []),
    "multi-test file not listed": (
        {"tests/x/two.py": TWO_TESTS},
        [],
        ["tests/x/two.py: 2 tests; split it into one file per test"],
    ),
    "multi-test file listed": ({"tests/x/two.py": TWO_TESTS}, ["tests/x/two.py"], []),
    "listed file holds one test": (
        {"tests/x/one.py": ONE_TEST},
        ["tests/x/one.py"],
        ["tests/x/one.py: holds 1 test; remove it from scripts/multi-test-files.txt"],
    ),
    "listed file does not exist": (
        {"tests/x/one.py": ONE_TEST},
        ["tests/x/gone.py"],
        ["tests/x/gone.py: no such test file; remove it from scripts/multi-test-files.txt"],
    ),
    "no allow-list file": (
        {"tests/x/two.py": TWO_TESTS},
        None,
        ["tests/x/two.py: 2 tests; split it into one file per test"],
    ),
}


@pytest.mark.parametrize("name", list(CHECK_CASES))
def test_one_test_per_file_check(ci_coverage, tmp_path, name):
    """
    Test that check_one_test_per_file reports exactly the expected errors.

    Flow:
    1. Write the case's test files and allow-list into a temporary repo
    2. Verify check_one_test_per_file returns the expected errors
    """
    files, allowed, expected = CHECK_CASES[name]
    for rel, source in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(source)
    if allowed is not None:
        allow_file = tmp_path / ci_coverage.MULTI_TEST_ALLOWLIST
        allow_file.parent.mkdir(parents=True)
        allow_file.write_text("# comment\n" + "".join(f"{line}\n" for line in allowed))

    errors = ci_coverage.check_one_test_per_file(tmp_path, sorted(files))

    assert errors == expected, f"{name}: wrong errors"
