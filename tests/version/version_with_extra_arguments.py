"""
Test for coi version - with extra arguments.

Tests that:
1. Run coi version with extra arguments
2. Verify the extra arguments are rejected with exit 2
3. Verify no version output is printed
"""

import subprocess


def test_version_with_extra_arguments(coi_binary):
    """
    Test version command with extra arguments.

    Flow:
    1. Run coi version with extra arguments
    2. Verify exit code is 2 (usage error)
    3. Verify the error names the first extra argument
    """
    result = subprocess.run(
        [coi_binary, "version", "extra", "arg", "another"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 2, f"Version with extra args should exit 2. stderr: {result.stderr}"

    assert 'unknown command "extra" for "coi version"' in result.stderr, (
        f"Should reject the first extra argument. Got:\n{result.stderr}"
    )

    assert result.stdout == "", f"No version output expected. Got:\n{result.stdout}"
