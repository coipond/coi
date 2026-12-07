"""
Test for scripts/check-ci-coverage.py - counting the tests in a file.

Tests that:
1. count_tests counts what pytest collects: module-level test_* functions and
   test_* methods of Test* classes, a parametrized test once, and no fixtures
   at either level
"""

import textwrap

import pytest

COUNT_CASES = {
    "two module tests": (
        """
        def test_a():
            pass

        def test_b():
            pass
        """,
        2,
    ),
    "two methods of a Test class": (
        """
        class TestThing:
            def test_a(self):
                pass

            def test_b(self):
                pass
        """,
        2,
    ),
    "methods of a non-Test class": (
        """
        class Helper:
            def test_a(self):
                pass

            def test_b(self):
                pass
        """,
        0,
    ),
    "parametrized test": (
        """
        import pytest

        @pytest.mark.parametrize("value", [1, 2, 3])
        def test_a(value):
            pass
        """,
        1,
    ),
    "test_ fixtures": (
        """
        import pytest
        from pytest import fixture

        @pytest.fixture
        def test_workspace(tmp_path):
            return tmp_path

        @pytest.fixture(scope="module")
        def test_data():
            return 1

        @fixture
        def test_other():
            return 2

        def test_a(test_workspace):
            pass
        """,
        1,
    ),
    "test_ fixture in a Test class": (
        """
        import pytest

        class TestThing:
            @pytest.fixture
            def test_setup(self):
                return 1

            def test_a(self, test_setup):
                pass
        """,
        1,
    ),
    "async test and a helper": (
        """
        async def test_a():
            pass

        def helper_test():
            pass
        """,
        1,
    ),
}


@pytest.mark.parametrize("name", list(COUNT_CASES))
def test_count_tests_matches_pytest_collection(ci_coverage, tmp_path, name):
    """
    Test that count_tests counts each kind of definition as pytest collects it.

    Flow:
    1. Write the case's source to a file
    2. Verify count_tests returns the expected count
    """
    source, expected = COUNT_CASES[name]
    path = tmp_path / "case.py"
    path.write_text(textwrap.dedent(source))

    assert ci_coverage.count_tests(path) == expected, f"{name}: wrong test count"
