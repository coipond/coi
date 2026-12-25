"""
Test for tests/support/helpers.py - the shared wait for a container's rules.

Tests that:
1. wait_for_rules_for_ip returns (ip, count) once a forward rule exists, and
   a chain that is not created yet keeps the poll going instead of ending it
2. A failed nft listing raises out of the wait instead of reading as "no rules"
3. A failed `coi container exec` reads as "no IP yet": the wait times out with
   ("", 0) instead of trusting the output of a failed exec
"""

import pytest

from support.helpers import wait_for_rules_for_ip


@pytest.fixture
def coi_ip_stub(tmp_path):
    """Stub `coi` scripts answering `container exec --capture -- hostname -I`
    with the JSON --capture prints: "ok" succeeds; "failed" prints the same
    but exits 1, the failed exec a real coi returns while the container is
    still booting."""

    def write(name, rc):
        script = tmp_path / name
        script.write_text(f'#!/bin/sh\necho \'{{"stdout": "10.0.0.1"}}\'\nexit {rc}\n')
        script.chmod(0o755)
        return str(script)

    return {"ok": write("coi-ok", 0), "failed": write("coi-failed", 1)}


@pytest.mark.parametrize(
    "nft_mode, stub, expected",
    [
        ("appears", "ok", ("10.0.0.1", 1)),
        ("fail", "ok", "raise"),
        ("rules", "failed", ("", 0)),
    ],
)
def test_wait_for_rules_for_ip(nft_stub, coi_ip_stub, nft_mode, stub, expected):
    nft_stub(nft_mode)
    if expected == "raise":
        with pytest.raises(AssertionError):
            wait_for_rules_for_ip(coi_ip_stub[stub], "coi-test", timeout=1)
    else:
        assert wait_for_rules_for_ip(coi_ip_stub[stub], "coi-test", timeout=1) == expected
