package network

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// With use_sudo=false the entry point runs no sudo at all: NftUsable and the
// iptables fallback both sit behind the sudo gate, so a host that would
// otherwise take the fallback gets neither rules nor probes.
func TestEnsureOpenConnectivity_UseSudoFalseRunsNoSudo(t *testing.T) {
	sudoLog := fakeForwardHost(t, nftIptables, openFallbackHost)
	prev := SudoEnabled()
	SetSudoAllowed(false)
	t.Cleanup(func() { SetSudoAllowed(prev) })

	EnsureOpenConnectivity("oc-sudo", logger.NewDiscard())()
	if got := sudoCalls(t, sudoLog); len(got) != 0 {
		t.Errorf("use_sudo=false must run no sudo, ran:\n%q", got)
	}
}

// The fallback rules go on the container's own network, not the default
// profile's bridge.
func TestEnsureOpenConnectivity_IptablesFallbackUsesContainerNetwork(t *testing.T) {
	sudoLog := fakeForwardHost(t, nftIptables, openFallbackHost)
	incusLog := containerNetIncus(t, "oc-ipt", "coinet1")

	EnsureOpenConnectivity("oc-ipt", logger.NewDiscard())
	if n := insertedRulesFor(t, sudoLog, "coinet1"); n != 2 {
		t.Errorf("want both rules on the container's own network, got %d:\n%q", n, sudoCalls(t, sudoLog))
	}
	if b, _ := os.ReadFile(incusLog); strings.Contains(string(b), "profile") {
		t.Errorf("must not read the default profile:\n%s", b)
	}
}

// The fallback also sits behind the config's own sudo gate: a config with
// use_sudo=false adds no rules even when the host would allow them.
func TestSetupForContainer_OpenUseSudoFalseRunsNoFallback(t *testing.T) {
	sudoLog := fakeForwardHost(t, nftIptables, openFallbackHost)
	containerNetIncus(t, "cb5", "coinet1")
	off := false
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, UseSudo: &off}, logger.NewDiscard())

	if err := m.SetupForContainer(t.Context(), "cb5"); err != nil {
		t.Fatal(err)
	}
	for _, c := range sudoCalls(t, sudoLog) {
		if strings.HasPrefix(c, "iptables -I") {
			t.Errorf("use_sudo=false must add no fallback rules, ran %q", c)
		}
	}
}

// openFallbackRulesPresent is openFallbackHost with the coi bridge rules
// already present, so teardown finds and removes them.
const openFallbackRulesPresent = `"nft list tables") exit 1 ;;
"iptables -L FORWARD -n") echo "Chain FORWARD (policy DROP)" ;;
"iptables -C"*) exit 0 ;;`

// Cleanup removes the iptables rules when no other container runs and keeps
// them while one does.
func TestEnsureOpenConnectivity_CleanupRemovesRules(t *testing.T) {
	t.Run("no other container", func(t *testing.T) {
		sudoLog := fakeForwardHost(t, nftIptables, openFallbackRulesPresent)
		containerNetIncus(t, "oc-clr", "coinet1")

		EnsureOpenConnectivity("oc-clr", logger.NewDiscard())()
		var removed int
		for _, c := range sudoCalls(t, sudoLog) {
			if strings.HasPrefix(c, "iptables -D FORWARD") && strings.Contains(c, " coinet1 ") {
				removed++
			}
		}
		if removed != 2 {
			t.Errorf("cleanup must remove both rules, got %d:\n%q", removed, sudoCalls(t, sudoLog))
		}
	})
	t.Run("running sibling keeps the rules", func(t *testing.T) {
		sudoLog := fakeForwardHost(t, nftIptables, openFallbackRulesPresent)
		containerNICIncus(t, "oc-keep", `{"type":"nic","network":"coinet1"}`,
			`*list\ --format=json) echo '[{"name":"other","state":{"status":"Running"}}]' ;;`)

		EnsureOpenConnectivity("oc-keep", logger.NewDiscard())()
		for _, c := range sudoCalls(t, sudoLog) {
			if strings.HasPrefix(c, "iptables -D FORWARD") {
				t.Errorf("must keep the rules while another container runs, ran %q", c)
			}
		}
	})
}

// Teardown removes the iptables fallback rules when no other coi container
// runs. The cached IP keeps it off the lease lookup.
func TestTeardown_RemovesIptablesFallbackRules(t *testing.T) {
	sudoLog := fakeForwardHost(t, nftIptables, openFallbackRulesPresent)
	containerNetIncus(t, "oc-td", "coinet1")
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen}, logger.NewDiscard())
	m.iptablesBridgeName = "coinet1"
	m.containerIP = "10.9.9.9"

	if err := m.Teardown(t.Context(), "oc-td"); err != nil {
		t.Fatal(err)
	}
	var removed int
	for _, c := range sudoCalls(t, sudoLog) {
		if strings.HasPrefix(c, "iptables -D FORWARD") && strings.Contains(c, " coinet1 ") {
			removed++
		}
	}
	if removed != 2 {
		t.Errorf("Teardown must remove both rules, got %d:\n%q", removed, sudoCalls(t, sudoLog))
	}
}

// With nft usable but no IP from setup, cleanup must not look the container
// up again: no rule was added without an IP, and the container may be gone —
// the lease poll would run to its 30 s deadline.
func TestTeardownOpenContainer_NoIPSkipsLeaseLookup(t *testing.T) {
	fakeForwardHost(t, nftIptables, `"nft list tables") exit 0 ;;`)
	incusLog := containerNetIncus(t, "oc-noip", "coinet1")
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen}, logger.NewDiscard())

	m.teardownOpenContainer("oc-noip", true)

	if b, _ := os.ReadFile(incusLog); strings.Contains(string(b), "query") {
		t.Errorf("cleanup must not look the container up again:\n%s", b)
	}
}

// The entry point installs the hairpin block and its cleanup removes it.
func TestEnsureOpenConnectivity_InstallsAndRemovesHairpinBlock(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "coi-hp-oc-1"
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	tableListing := `"list table bridge coi") echo "table bridge coi {"; echo "chain ` + hairpinChain(c) + ` {"; echo "}"; echo "}" ;;`
	logPath := fakeBridgeNft(t, hairpinChain(c), "", tableListing)
	fakeIncus(t)

	cleanup := EnsureOpenConnectivity(c, logger.NewDiscard())
	if calls := readCalls(t, logPath); !strings.Contains(calls, `ip saddr 10.0.0.2 meta obrname "incusbr0" counter drop`) {
		t.Errorf("must install the hairpin chain, got:\n%s", calls)
	}
	if strings.Contains(readCalls(t, logPath), "delete chain bridge coi "+hairpinChain(c)) {
		t.Fatalf("setup must not remove the hairpin chain, got:\n%s", readCalls(t, logPath))
	}
	cleanup()
	if calls := readCalls(t, logPath); !strings.Contains(calls, "delete chain bridge coi "+hairpinChain(c)) {
		t.Errorf("cleanup must remove the hairpin chain, got:\n%s", calls)
	}
}
