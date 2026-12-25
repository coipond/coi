"""
Test for tests/support/helpers.py - the shared wait for a container's rules.

Tests that:
1. wait_for_rules_for_ip returns (ip, count) once a forward rule exists, and
   a chain that is not created yet keeps the poll going instead of ending it
2. A failed nft listing raises out of the wait instead of reading as "no rules"
3. The wait times out with ("", 0) when the IP read yields no address: the
   in-container command failed (real coi: exit 0, empty stdout, the command's
   exit code in the JSON) or coi itself failed (exit 1)
"""

import pytest

from support.helpers import wait_for_rules_for_ip


@pytest.fixture
def coi_ip_stub(tmp_path):
    """Stub `coi` scripts answering `container exec --capture -- hostname -I`:
    "ok" prints the IP as --capture JSON; "booting" prints the JSON a real
    coi returns when the in-container command fails (exit 0, empty stdout,
    the command's exit code in the JSON); "failed" prints the IP but exits 1,
    coi itself failing before any capture."""

    def write(name, stdout_json, rc):
        script = tmp_path / name
        script.write_text(f"#!/bin/sh\nprintf '%s' '{stdout_json}'\nexit {rc}\n")
        script.chmod(0o755)
        return str(script)

    return {
        "ok": write("coi-ok", '{"stdout": "10.0.0.1"}', 0),
        "booting": write(
            "coi-booting",
            '{"stdout": "", "stderr": "exec failed", "exit_code": 1, "error": "exit status 1"}',
            0,
        ),
        "failed": write("coi-failed", '{"stdout": "10.0.0.1"}', 1),
    }


@pytest.mark.parametrize(
    "nft_mode, stub, expected, timeout",
    [
        ("appears", "ok", ("10.0.0.1", 1), 5),
        ("fail", "ok", "raise", 5),
        ("rules", "booting", ("", 0), 1),
        ("rules", "failed", ("", 0), 1),
    ],
)
def test_wait_for_rules_for_ip(nft_stub, coi_ip_stub, nft_mode, stub, expected, timeout):
    nft_stub(nft_mode)
    if expected == "raise":
        with pytest.raises(AssertionError):
            wait_for_rules_for_ip(coi_ip_stub[stub], "coi-test", timeout=timeout)
    else:
        assert wait_for_rules_for_ip(coi_ip_stub[stub], "coi-test", timeout=timeout) == expected
