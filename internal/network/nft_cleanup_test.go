package network

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// LogPrefixes is the contract between the LOG rules internal/nftmonitor
// installs and the matchers of the nft log and ruleset: all of them match
// rules on exactly these tokens.
func TestLogPrefixes(t *testing.T) {
	want := []string{"NFT_COI[", "NFT_DNS[", "NFT_SUSPICIOUS["}
	if !slices.Equal(LogPrefixes, want) {
		t.Errorf("LogPrefixes = %v, want %v", LogPrefixes, want)
	}
}

// CleanupNFTMonitoringRules deletes exactly the LOG rules whose bracketed
// token carries this IP: rules older coi versions installed must keep being
// matched, and "10.0.0.5" must not match a rule for "10.0.0.50".
func TestCleanupNFTMonitoringRules_DeletesOnlyOwnIPRules(t *testing.T) {
	list := filepath.Join(t.TempDir(), "list")
	canned := "ip saddr 10.0.0.5 ip daddr 169.254.169.254 log prefix \"NFT_SUSPICIOUS[10.0.0.5]: \" counter # handle 41\n" +
		"ip saddr 10.0.0.5 udp dport 53 log prefix \"NFT_DNS[10.0.0.5]: \" counter # handle 42\n" +
		"ip saddr 10.0.0.5 limit rate 10/second log prefix \"NFT_COI[10.0.0.5]: \" counter # handle 43\n" +
		"ip saddr 10.0.0.50 log prefix \"NFT_COI[10.0.0.50]: \" counter # handle 44\n" +
		"ip saddr 10.9.9.9 log prefix \"OTHER[10.9.9.9]: \" counter # handle 45\n"
	if err := os.WriteFile(list, []byte(canned), 0o600); err != nil {
		t.Fatal(err)
	}
	sudoCase := fmt.Sprintf("\"nft -a list\"*) cat %q ;;", list)
	logPath := fakeForwardHost(t, nftIptables, sudoCase)

	if err := CleanupNFTMonitoringRules("10.0.0.5"); err != nil {
		t.Fatal(err)
	}

	deleted := map[string]bool{}
	for _, call := range sudoCalls(t, logPath) {
		if rest, ok := strings.CutPrefix(call, "nft delete rule ip filter FORWARD handle "); ok {
			deleted[rest] = true
		}
	}
	want := map[string]bool{"41": true, "42": true, "43": true}
	if !maps.Equal(deleted, want) {
		t.Errorf("deleted handles %v, want %v", deleted, want)
	}
}
