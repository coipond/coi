"""
Test for tests/support/helpers.py - the strict forward-rule counter.

Tests that:
1. container_forward_rule_count raises when nft fails or reports the chain
   missing, so a "rules are gone" check cannot pass without having looked
2. An empty IP raises instead of counting 0
3. Only the container's own rules count: a prefix IP's rules (10.0.0.10 for
   10.0.0.1) and an unrelated IP count 0
"""

import pytest

from support.helpers import container_forward_rule_count


@pytest.mark.parametrize(
    "mode, ip, expected",
    [
        ("fail", "10.0.0.1", "raise"),
        ("enoent", "10.0.0.1", "raise"),
        ("rules", "10.0.0.1", 1),
        ("rules", "10.0.0.10", 2),
        ("rules", "10.0.0.99", 0),
        ("rules", "", "raise"),
    ],
)
def test_forward_rule_count_is_strict(nft_stub, mode, ip, expected):
    nft_stub(mode)
    if expected == "raise":
        with pytest.raises(AssertionError):
            container_forward_rule_count(ip)
    else:
        assert container_forward_rule_count(ip) == expected
