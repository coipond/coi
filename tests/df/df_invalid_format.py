"""Test that coi df rejects an invalid --format with exit code 2."""

import subprocess


def test_df_invalid_format(coi_binary):
    result = subprocess.run(
        [coi_binary, "df", "--format=yaml"],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 2, f"want exit 2, got {result.returncode}: {result.stderr}"
    assert "invalid format 'yaml'" in result.stderr, f"stderr: {result.stderr}"
