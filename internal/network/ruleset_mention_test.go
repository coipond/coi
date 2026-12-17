package network

import (
	"regexp"
	"testing"
)

// rulesetMentions reports whether the nft ruleset text names needle as a whole
// token: an address or name, not a prefix of a longer one (10.211.88.6 is not
// mentioned by a rule for 10.211.88.63, nor coi-vm-1 by coi-vm-12).
func rulesetMentions(rules, needle string) bool {
	re := regexp.MustCompile(`(^|[^0-9A-Za-z._:-])` + regexp.QuoteMeta(needle) + `($|[^0-9A-Za-z._:-])`)
	return re.MatchString(rules)
}

func TestRulesetMentions_WholeTokensOnly(t *testing.T) {
	for _, tc := range []struct {
		rules, needle string
		want          bool
	}{
		{`ip saddr 10.211.88.63 accept`, "10.211.88.6", false},
		{`ip saddr 10.211.88.6 accept`, "10.211.88.6", true},
		{`ip saddr 10.211.88.6/32 accept`, "10.211.88.6", true},
		{`ip saddr { 10.211.88.5, 10.211.88.6 }`, "10.211.88.6", true},
		{`ip daddr 110.211.88.6 drop`, "10.211.88.6", false},
		{`ip saddr 10.211.88.6.1 drop`, "10.211.88.6", false},
		{`comment "coi-vm-12"`, "coi-vm-1", false},
		{`comment "coi-vm-1"`, "coi-vm-1", true},
		{`iifname "tap0a1b" drop`, "tap0a1b", true},
		{`iifname "tap0a1bc" drop`, "tap0a1b", false},
		{"", "10.211.88.6", false},
	} {
		if got := rulesetMentions(tc.rules, tc.needle); got != tc.want {
			t.Errorf("rulesetMentions(%q, %q) = %v, want %v", tc.rules, tc.needle, got, tc.want)
		}
	}
}
