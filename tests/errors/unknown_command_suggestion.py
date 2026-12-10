"""
Test for coi <near-miss-command> - suggestion.

Tests that:
1. An unknown command near a real one exits 2 (usage)
2. It prints a "Did you mean this?" suggestion naming the real command
"""

import subprocess

from support.cli import EXIT_USAGE


def test_unknown_command_suggests_similar(coi_binary):
    """
    Flow:
    1. Run `coi lst` (a near-miss for `coi list`)
    2. Verify it exits 2 and suggests "list"
    """
    result = subprocess.run(
        [coi_binary, "lst"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    combined = result.stdout + result.stderr
    assert result.returncode == EXIT_USAGE, (
        f"coi lst should exit {EXIT_USAGE}, got {result.returncode}. Output:\n{combined}"
    )
    assert "did you mean this?" in combined.lower(), f"Should offer a suggestion. Got:\n{combined}"
    assert "list" in combined.lower(), f"Suggestion should mention 'list'. Got:\n{combined}"
