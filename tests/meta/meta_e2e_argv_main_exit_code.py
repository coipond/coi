"""
Test for scripts/check-e2e-argv.py - main's exit code.

Tests that:
1. main exits 1 when a collected command line fails to parse
2. main exits 0 when every collected command line parses
3. main exits 0 when the only bad line carries the skip marker
"""

BAD = 'subprocess.run([coi_binary, "shell", "--resume", sid])\n'
GOOD = 'subprocess.run([coi_binary, "list", "--all"])\n'
MARKED = 'subprocess.run([coi_binary, "shell", "--resume", sid])  # argv-check: skip (real id)\n'


def test_main_exit_code(e2e_argv, coi_binary, tmp_path, monkeypatch):
    """
    Test main's exit code on a failing, a passing and a marked file.

    Flow:
    1. Write one test file per case under a repo-shaped temp dir
    2. Verify main returns 1, 0 and 0 respectively
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "tests" / "x").mkdir(parents=True)
    for name, source in [("bad.py", BAD), ("good.py", GOOD), ("marked.py", MARKED)]:
        (tmp_path / "tests" / "x" / name).write_text(source)

    def run(name):
        return e2e_argv.main(["--coi", str(coi_binary), f"tests/x/{name}"])

    assert run("bad.py") == 1
    assert run("good.py") == 0
    assert run("marked.py") == 0
