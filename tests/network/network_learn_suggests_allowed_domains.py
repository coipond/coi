"""
Test for network learn mode - coi run suggests an allowed_domains list.

Tests that:
1. Learn mode reaches the internet as open mode does
2. When coi run ends, stderr carries an allowed_domains block
3. The block lists the public address the command reached, with its port
4. Private addresses the command reached are left out
"""

import os
import re
import subprocess
import tempfile

LEARN_CONFIG = '[network]\nmode = "learn"\n'

# One suggested entry: "1.2.3.4", # 1.2.3.4 tcp/80
ENTRY = re.compile(r'^\s+"([^"]+)", # (.+)$')


def suggested_entries(stderr):
    """Return {entry: comment} of the allowed_domains block in stderr."""
    entries = {}
    in_block = False
    for line in stderr.splitlines():
        if line.startswith("allowed_domains = ["):
            in_block = True
            continue
        if in_block and line.startswith("]"):
            break
        match = ENTRY.match(line) if in_block else None
        if match:
            entries[match.group(1)] = match.group(2)
    return entries


def test_learn_mode_suggests_allowed_domains(coi_binary, workspace_dir, cleanup_containers):
    """
    Flow:
    1. coi run with a trusted COI_CONFIG setting learn mode
    2. The command fetches http://example.com and probes 192.168.1.1
    3. The suggestion lists an address with tcp/80 and no 192.168. address
    """
    with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
        f.write(LEARN_CONFIG)
        config_file = f.name

    try:
        env = os.environ.copy()
        env["COI_CONFIG"] = config_file
        result = subprocess.run(
            [
                coi_binary,
                "run",
                "--workspace",
                workspace_dir,
                "--",
                "sh",
                "-c",
                "curl -s --connect-timeout 10 -o /dev/null -w 'status=%{http_code}\\n' "
                "http://example.com; curl -s --connect-timeout 2 http://192.168.1.1 >/dev/null; true",
            ],
            capture_output=True,
            text=True,
            timeout=240,
            env=env,
        )
        output = f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        assert result.returncode == 0, f"coi run failed (rc={result.returncode}):\n{output}"
        assert "status=200" in result.stdout + result.stderr, (
            f"learn mode should reach example.com:\n{output}"
        )

        entries = suggested_entries(result.stderr)
        assert entries, f"no allowed_domains block on stderr:\n{output}"
        assert "review every entry" in result.stderr, f"suggestion header missing:\n{output}"
        assert any("tcp/80" in comment for comment in entries.values()), (
            f"the example.com address (tcp/80) is not suggested: {entries}"
        )
        assert not [e for e in entries if e.startswith("192.168.")], (
            f"private addresses must not be suggested: {entries}"
        )
    finally:
        os.unlink(config_file)
