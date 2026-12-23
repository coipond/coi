package network

import (
	"errors"
	"os"
	"path/filepath"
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

	cleanup, pathOpen := EnsureOpenConnectivity("oc-sudo", logger.NewDiscard())
	if !pathOpen {
		t.Error("use_sudo=false needs no rule: the path is open, not failed")
	}
	cleanup()
	if got := sudoCalls(t, sudoLog); len(got) != 0 {
		t.Errorf("use_sudo=false must run no sudo, ran:\n%q", got)
	}
}

// The fallback rules go on the container's own network, not the default
// profile's bridge.
func TestEnsureOpenConnectivity_IptablesFallbackUsesContainerNetwork(t *testing.T) {
	sudoLog := fakeForwardHost(t, nftIptables, openFallbackHost)
	incusLog := containerNetIncus(t, "oc-ipt", "coinet1")

	_, pathOpen := EnsureOpenConnectivity("oc-ipt", logger.NewDiscard())
	if !pathOpen {
		t.Error("the fallback added its rules: pathOpen must be true")
	}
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

		cleanup, _ := EnsureOpenConnectivity("oc-clr", logger.NewDiscard())
		cleanup()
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

		cleanup, _ := EnsureOpenConnectivity("oc-keep", logger.NewDiscard())
		cleanup()
		for _, c := range sudoCalls(t, sudoLog) {
			if strings.HasPrefix(c, "iptables -D FORWARD") {
				t.Errorf("must keep the rules while another container runs, ran %q", c)
			}
		}
	})
}

// fakeNftScriptSudo puts a fake `sudo` on PATH that stands in for nft: a
// `nft -f -` script whose text matches failPattern is refused (every script
// when failPattern matches anything), the others are logged to the returned
// path. A `list chain bridge coi` query reports no chain, so a hairpin block
// is always re-installed. Sudo is allowed for the test.
func fakeNftScriptSudo(t *testing.T, failPattern string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\nshift 2\ncase \"$*\" in\n" +
		`"list chain bridge coi "*) echo "Error: No such file or directory" >&2; exit 1 ;;` + "\n" +
		`"-f -") s=$(cat); if printf "%s" "$s" | grep -q "` + failPattern + `"; then echo "Error: Operation not permitted" >&2; exit 1; fi; printf "%s\n" "$s" >> "` + logPath + `" ;;` + "\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := SudoEnabled()
	SetSudoAllowed(true)
	t.Cleanup(func() { SetSudoAllowed(prev) })
	return logPath
}

// openNftContainer gives the entry point a container with a lease on incusbr0
// without a running Incus.
func openNftContainer(t *testing.T, name string) {
	t.Helper()
	fakeIncus(t)
	instanceNetCache.Store(name, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(name) })
}

// collectLog is a SessionLogger that keeps the warning lines.
func collectLog() (*logger.SessionLogger, *[]string) {
	var warns []string
	return logger.NewFunc(func(string) {}, func(s string) { warns = append(warns, s) }), &warns
}

// warnAbout reports whether any collected warning mentions want.
func warnAbout(warns *[]string, want string) bool {
	for _, w := range *warns {
		if strings.Contains(w, want) {
			return true
		}
	}
	return false
}

// A hairpin block that cannot be installed is a warning, not a closed path: the
// open rules are still put in place, so the container has its route and the
// caller must keep going (the health probe keeps testing).
func TestEnsureOpenConnectivity_HairpinFailureKeepsPathOpen(t *testing.T) {
	logPath := fakeNftScriptSudo(t, "meta obrname")
	const c = "oc-hairpin-fail"
	openNftContainer(t, c)

	log, warns := collectLog()
	cleanup, pathOpen := EnsureOpenConnectivity(c, log)
	if !pathOpen {
		t.Errorf("the open rules were added, the path is open. warnings: %q", *warns)
	}
	if !warnAbout(warns, "hairpin") {
		t.Errorf("the hairpin failure must be reported, got %q", *warns)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "coi-10.0.0.2") {
		t.Errorf("the open mode rules must still be applied, nft scripts:\n%s", b)
	}
	cleanup()
}

// nft refuses the open mode rules: no forward rule is in place, so the path is
// closed and the caller must say so (the health probe stops instead of testing
// through a closed path).
func TestEnsureOpenConnectivity_RuleFailureClosesPath(t *testing.T) {
	fakeNftScriptSudo(t, ".")
	const c = "oc-rules-fail"
	openNftContainer(t, c)

	log, warns := collectLog()
	cleanup, pathOpen := EnsureOpenConnectivity(c, log)
	if pathOpen {
		t.Error("nft refused every script: no forward rule is in place")
	}
	if !warnAbout(warns, "could not add open mode rules") {
		t.Errorf("the rule failure must be reported, got %q", *warns)
	}
	cleanup()
}

// Without a lease no rule can name the container: nft is usable but nothing
// was added, so the path is closed and no coi-<ip> script reaches nft.
func TestEnsureOpenConnectivity_NoIPClosesPath(t *testing.T) {
	logPath := fakeNftScriptSudo(t, "zzz-no-script-matches-zzz")
	orig := openContainerIP
	t.Cleanup(func() { openContainerIP = orig })
	openContainerIP = func(string) (string, error) {
		return "", errors.New("timeout waiting for container IP after 30 seconds")
	}
	const c = "oc-noip"
	fakeIncus(t)

	log, warns := collectLog()
	cleanup, pathOpen := EnsureOpenConnectivity(c, log)
	if pathOpen {
		t.Error("no IP: no forward rule names the container")
	}
	if !warnAbout(warns, "could not get container IP") {
		t.Errorf("the missing IP must be reported, got %q", *warns)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "coi-") {
		t.Errorf("no open mode rule may be added without an IP, nft scripts:\n%s", b)
	}
	cleanup()
}

// The iptables fallback could not add its rules: same verdict on a host
// without usable nft.
func TestEnsureOpenConnectivity_FallbackRuleFailureClosesPath(t *testing.T) {
	fakeForwardHost(t, nftIptables, openFallbackHost+"\n"+sudoRefusesIptables)
	containerNetIncus(t, "oc-ipt-fail", "coinet1")

	log, warns := collectLog()
	cleanup, pathOpen := EnsureOpenConnectivity("oc-ipt-fail", log)
	if pathOpen {
		t.Error("sudo refused the iptables rules: no forward rule is in place")
	}
	if !warnAbout(warns, "could not add iptables bridge rules") {
		t.Errorf("the rule failure must be reported, got %q", *warns)
	}
	cleanup()
}

// The fallback needs the container's own bridge: without it no rule can be
// placed on any bridge.
func TestEnsureOpenConnectivity_FallbackWithoutBridgeNameClosesPath(t *testing.T) {
	fakeForwardHost(t, nftIptables, openFallbackHost)
	fakeIncusInstance(t, "", "")

	log, warns := collectLog()
	cleanup, pathOpen := EnsureOpenConnectivity("oc-noname", log)
	if pathOpen {
		t.Error("the container's bridge is unknown: no rule could be placed")
	}
	if !warnAbout(warns, "could not get bridge name") {
		t.Errorf("the missing bridge name must be reported, got %q", *warns)
	}
	cleanup()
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

	cleanup, _ := EnsureOpenConnectivity(c, logger.NewDiscard())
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
