"""
Test for tests/conftest.py - every run reaches only its own containers.

Tests that:
1. A nested pytest run that loads the real tests/conftest.py, with a stub coi
   binary that logs $COI_CONTAINER_PREFIX and its argv, sends every
   `kill --all` (the test's own and the session-finish one) under a
   `coi-t<6 hex>-` prefix, for a passing and for a failing nested test
2. That holds when the outer environment exports another prefix: the exported
   one is never used
3. Two runs get different prefixes
"""

import os
import re
import subprocess
import sys
from pathlib import Path

REAL_CONFTEST = Path(__file__).resolve().parents[1] / "conftest.py"
RUN_PREFIX = re.compile(r"coi-t[0-9a-f]{6}-")

STUB = """\
#!/bin/sh
echo "$COI_CONTAINER_PREFIX $*" >> "$STUB_LOG"
"""

NESTED_TESTS = """\
import subprocess


def test_passing(coi_binary):
    subprocess.run([coi_binary, "kill", "--all", "--force"], check=True)


def test_failing(coi_binary):
    subprocess.run([coi_binary, "kill", "--all", "--force"], check=True)
    assert False, "failing on purpose"
"""


def _nested_run(root, name, outer_prefix):
    """Run the nested tests under the real conftest; return (prefixes of its
    `kill --all` calls, the prefix of every stub call)."""
    run_dir = root / name
    run_dir.mkdir()
    (run_dir / "conftest.py").symlink_to(REAL_CONFTEST)
    (run_dir / "test_nested.py").write_text(NESTED_TESTS)
    (run_dir / "pytest.ini").write_text("[pytest]\naddopts = -p no:cacheprovider\n")
    stub = run_dir / "coi-stub"
    stub.write_text(STUB)
    stub.chmod(0o755)
    log = run_dir / "stub.log"

    env = {**os.environ, "COI_BINARY": str(stub), "STUB_LOG": str(log)}
    if outer_prefix is None:
        env.pop("COI_CONTAINER_PREFIX", None)
    else:
        env["COI_CONTAINER_PREFIX"] = outer_prefix
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-c", "pytest.ini", "-p", "no:randomly", "-q"],
        cwd=run_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    # one passing and one failing nested test, and the run ended as pytest ends a failed run
    assert "1 failed, 1 passed" in result.stdout, result.stdout + result.stderr

    calls = [line.split(" ", 1) for line in log.read_text().splitlines()]
    kills = [prefix for prefix, argv in calls if argv.startswith("kill --all")]
    return kills, [prefix for prefix, _ in calls]


def test_conftest_run_prefix(tmp_path):
    """
    Test that each run kills only under a prefix of its own.

    Flow:
    1. Run the nested tests with no prefix exported, and again with one exported
    2. Verify every `kill --all` carries one `coi-t<6 hex>-` prefix: two from
       the tests (passing and failing) and one from the session finish
    3. Verify every other stub call carries the same prefix, and the exported one never appears
    4. Verify the two runs got different prefixes
    """
    exported = "coi-exported-by-user-"
    runs = [
        _nested_run(tmp_path, "unset", None),
        _nested_run(tmp_path, "exported", exported),
    ]

    prefixes = []
    for kills, every_call in runs:
        assert len(kills) == 3, f"expected 3 `kill --all` calls, got {kills}"
        assert all(RUN_PREFIX.fullmatch(p) for p in kills), f"kill --all prefixes: {kills}"
        assert len(set(every_call)) == 1, f"one prefix per run, got {every_call}"
        assert exported not in every_call
        prefixes.append(every_call[0])

    assert prefixes[0] != prefixes[1], f"two runs shared the prefix {prefixes[0]}"
