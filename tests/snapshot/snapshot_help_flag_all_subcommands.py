"""
Test for coi snapshot - -h and --help work for all subcommands.

Tests that:
1. -h and --help work for all subcommands
"""

import subprocess


def test_snapshot_help_flag_all_subcommands(coi_binary):
    """
    Test that -h and --help work for all subcommands.
    """
    subcommands = ["create", "list", "restore", "delete", "info"]

    for subcmd in subcommands:
        for help_flag in ["-h", "--help"]:
            result = subprocess.run(
                [coi_binary, "snapshot", subcmd, help_flag],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert result.returncode == 0, f"Help should work for {subcmd} with {help_flag}"
            assert "Usage:" in result.stdout, f"Help output should show usage for {subcmd}"
            assert "Flags:" in result.stdout or "flags" in result.stdout.lower(), (
                f"Help should show flags for {subcmd}"
            )
