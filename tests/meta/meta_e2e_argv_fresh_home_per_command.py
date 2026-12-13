"""
Test for scripts/check-e2e-argv.py - a fresh HOME and cwd per command.

Tests that:
1. A command that writes into HOME does not change the verdict of the next
   command in the same run
"""


def test_fresh_home_per_command(e2e_argv, tmp_path, monkeypatch):
    """
    Test that HOME does not leak between commands of one run.

    Flow:
    1. Write a fake coi: `mark` touches $HOME/marker, `check` exits 2 when
       the marker exists
    2. Run a test file with mark then check
    3. Verify main exits 0 - each command saw an empty HOME
    """
    fake = tmp_path / "fake-coi"
    fake.write_text(
        '#!/bin/sh\ncase "$1" in\n'
        '  mark) touch "$HOME/marker" ;;\n'
        '  check) [ -f "$HOME/marker" ] && { echo "Error: marker found"; exit 2; } ;;\n'
        "esac\nexit 0\n"
    )
    fake.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "tests" / "x").mkdir(parents=True)
    (tmp_path / "tests" / "x" / "t.py").write_text(
        'subprocess.run([coi_binary, "mark"])\nsubprocess.run([coi_binary, "check"])\n'
    )

    assert e2e_argv.main(["--coi", str(fake), "tests/x/t.py"]) == 0
