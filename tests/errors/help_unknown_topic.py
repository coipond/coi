"""
Test for coi help <unknown-topic> - exit code and message.

Tests that:
1. An unknown help topic exits 0
2. It prints "Unknown help topic"
"""

import subprocess


def test_help_unknown_topic(coi_binary):
    """
    Flow:
    1. Run `coi help bogus-topic`
    2. Verify it exits 0 and prints "Unknown help topic"
    """
    result = subprocess.run(
        [coi_binary, "help", "bogus-topic"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    combined = result.stdout + result.stderr
    assert result.returncode == 0, (
        f"coi help bogus-topic should exit 0, got {result.returncode}. Output:\n{combined}"
    )
    assert "unknown help topic" in combined.lower(), (
        f"Should report an unknown help topic. Got:\n{combined}"
    )
