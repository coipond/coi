"""
Test for tests/support/helpers.py - waits tolerate a chain that is not there yet.

Tests that:
1. wait_for_firewall_rules keeps polling while the chain is missing and
   returns True once it appears
2. An nft error that is not a missing chain raises out of the wait
"""

import pytest

import support.helpers as helpers
from support.helpers import wait_for_firewall_rules


@pytest.mark.parametrize("mode, expect", [("appears", True), ("fail", "raise")])
def test_wait_tolerates_a_missing_chain(monkeypatch, nft_stub, mode, expect):
    monkeypatch.setattr(helpers, "container_ipv4", lambda name: "10.0.0.1")
    nft_stub(mode)
    if expect == "raise":
        with pytest.raises(AssertionError):
            wait_for_firewall_rules("coi-test", timeout=5, poll_interval=0.05)
    else:
        assert wait_for_firewall_rules("coi-test", timeout=5, poll_interval=0.05) is True
