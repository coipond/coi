"""Fixtures for tests/meta."""

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def ci_coverage():
    """Load scripts/check-ci-coverage.py, whose hyphenated name blocks a plain import."""
    path = REPO_ROOT / "scripts" / "check-ci-coverage.py"
    spec = importlib.util.spec_from_file_location("check_ci_coverage", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
