package network

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

func TestBridgeIsolationCmds(t *testing.T) {
	got := joinCmds(bridgeIsolationCmds("coi-iso-coi-abc-1", "veth1a2b"))
	want := []string{
		"add table bridge coi",
		"add chain bridge coi coi-iso-coi-abc-1 { type filter hook forward priority filter ; policy accept ; }",
		`add rule bridge coi coi-iso-coi-abc-1 iifname "veth1a2b" counter drop comment "coi-iso-coi-abc-1"`,
		`add rule bridge coi coi-iso-coi-abc-1 oifname "veth1a2b" counter drop comment "coi-iso-coi-abc-1"`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// bridgeChainListing is how nft lists the chain for veth.
func bridgeChainListing(chain, veth string) string {
	return fmt.Sprintf(`table bridge coi {
	chain %[1]s {
		type filter hook forward priority filter; policy accept;
		iifname "%[2]s" counter packets 0 bytes 0 drop comment "%[1]s"
		oifname "%[2]s" counter packets 0 bytes 0 drop comment "%[1]s"
	}
}
`, chain, veth)
}

func TestBridgeIsolationInPlace(t *testing.T) {
	listing := bridgeChainListing("coi-iso-c", "veth1a2b")
	if !bridgeIsolationInPlace(listing, "veth1a2b") {
		t.Error("the chain for the current veth must be in place")
	}
	if bridgeIsolationInPlace(listing, "veth9z9z") {
		t.Error("a chain for an earlier veth must not be in place")
	}
	half := strings.Replace(listing, `oifname "veth1a2b"`, `oifname "other"`, 1)
	if bridgeIsolationInPlace(half, "veth1a2b") {
		t.Error("a chain dropping only one direction must not be in place")
	}
}

func TestParseBridgeIsolationContainers(t *testing.T) {
	output := bridgeChainListing("coi-iso-coi-abc-1", "veth0") +
		bridgeChainListing("coi-iso-coi-def-2", "veth1") +
		"table bridge coi {\n\tchain other {\n\t}\n}\n"
	got := parseBridgeIsolationContainers(output)
	if want := []string{"coi-abc-1", "coi-def-2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := parseBridgeIsolationContainers(""); len(got) != 0 {
		t.Errorf("empty listing gave %v", got)
	}
}

// fakeBridgeNft installs a fake sudo whose `nft list chain bridge coi <chain>`
// prints listing (fails with "No such file or directory" when it is "") and
// that logs every call; returns the log path. extra arms are shell `case`
// arms matched before that one, e.g. to answer `nft list table bridge coi`.
func fakeBridgeNft(t *testing.T, chain, listing string, extra ...string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	answer := `echo "Error: No such file or directory" >&2; exit 1`
	if listing != "" {
		listPath := filepath.Join(dir, "chain.txt")
		if err := os.WriteFile(listPath, []byte(listing), 0o600); err != nil {
			t.Fatal(err)
		}
		answer = fmt.Sprintf("cat %q", listPath)
	}
	extraArms := ""
	for _, arm := range extra {
		extraArms += arm + "\n"
	}
	script := fmt.Sprintf(`#!/bin/sh
shift 2
echo "$*" >> %q
case "$*" in
%s"-f -") cat >> %q ;;
"list chain bridge coi %s") %s ;;
esac
exit 0
`, logPath, extraArms, logPath, chain, answer)
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	// ApplyBridgeIsolation checks for the nft binary before using sudo.
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := SudoEnabled()
	SetSudoAllowed(true)
	t.Cleanup(func() { SetSudoAllowed(prev) })
	return logPath
}

// A new container gets the chain; one already on the current veth is left
// alone; one left on an earlier veth is replaced in the same transaction.
func TestApplyBridgeIsolation(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "coi-iso-test-1"
	chain := bridgeIsolationChain(c)
	// The cached answer stands in for the instance query; "lo" exists, as a
	// cached veth must.
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })

	for _, tc := range []struct {
		name, listing string
		want          []string // script lines, in order; nil: no script
	}{
		{"new", "", []string{
			"add table bridge coi",
			"add chain bridge coi " + chain,
			`iifname "lo" counter drop`,
			`oifname "lo" counter drop`,
		}},
		{"in place", bridgeChainListing(chain, "lo"), nil},
		{"stale veth", bridgeChainListing(chain, "veth9z9z"), []string{
			"delete chain bridge coi " + chain,
			"add table bridge coi",
			"add chain bridge coi " + chain,
			`iifname "lo" counter drop`,
			`oifname "lo" counter drop`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeBridgeNft(t, chain, tc.listing)
			if err := ApplyBridgeIsolation(c); err != nil {
				t.Fatal(err)
			}
			calls := readCalls(t, logPath)
			i := strings.Index(calls, "-f -\n")
			if tc.want == nil {
				if i >= 0 {
					t.Fatalf("a chain in place must not be touched, got:\n%s", calls)
				}
				return
			}
			if i < 0 {
				t.Fatalf("no nft script, got:\n%s", calls)
			}
			lines := strings.Split(strings.TrimSpace(calls[i+len("-f -\n"):]), "\n")
			if len(lines) != len(tc.want) {
				t.Fatalf("script =\n%s\nwant %d lines", strings.Join(lines, "\n"), len(tc.want))
			}
			for j, w := range tc.want {
				if !strings.Contains(lines[j], w) {
					t.Errorf("line %d = %q, want %q", j, lines[j], w)
				}
			}
		})
	}
}

// A veth name that is not an interface name never reaches an nft rule.
func TestApplyBridgeIsolation_RefusesBadVeth(t *testing.T) {
	logPath := fakeBridgeNft(t, bridgeIsolationChain("c"), "")
	for _, veth := range []string{`x" accept`, "veth 1", "", "averyveryverylongname", "a/b"} {
		if err := applyBridgeIsolation("c", veth); err == nil {
			t.Errorf("veth %q must be refused", veth)
		}
	}
	if calls, err := os.ReadFile(logPath); err == nil && len(calls) > 0 {
		t.Errorf("a refused veth must not reach nft, got:\n%s", calls)
	}
	if !hostInterfaceNameRE.MatchString("veth1a2B_3.x-") {
		t.Error("a valid interface name must pass")
	}
}

// The boot block comes with the bridge isolation chain in restricted and
// allowlist mode, so a neighbour without port isolation cannot reach the
// container while it boots; open mode gets the boot block only.
func TestApplyBootIsolation(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "coi-iso-boot-1"
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	for _, tc := range []struct {
		mode  config.NetworkMode
		chain bool
	}{
		{config.NetworkModeRestricted, true},
		{config.NetworkModeAllowlist, true},
		{config.NetworkModeOpen, false},
		{config.NetworkModeLearn, false},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			logPath := fakeBridgeNft(t, bridgeIsolationChain(c), "")
			if err := ApplyBootIsolation(c, tc.mode); err != nil {
				t.Fatal(err)
			}
			calls := readCalls(t, logPath)
			if !strings.Contains(calls, bootBlockComment(c)) {
				t.Errorf("no boot block, got:\n%s", calls)
			}
			if got := strings.Contains(calls, "add chain bridge coi "+bridgeIsolationChain(c)); got != tc.chain {
				t.Errorf("bridge isolation chain installed = %v, want %v; calls:\n%s", got, tc.chain, calls)
			}
		})
	}
}

// After a restart the container has a new veth and both chains are still
// bound to the old one: ApplyBootIsolation must replace both, or the new veth
// carries neither the boot block nor the bridge isolation.
func TestApplyBootIsolation_RebindsOldVethChains(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "coi-iso-rebind-1"
	isoChain := bridgeIsolationChain(c)
	bootChain := bootBlockComment(c)
	dir := t.TempDir()
	bootPath := filepath.Join(dir, "boot.txt")
	bootListing := fmt.Sprintf(`table netdev coi {
	chain %[1]s {
		type filter hook ingress device "vethold" priority -500; policy accept;
	}
}
`, bootChain)
	if err := os.WriteFile(bootPath, []byte(bootListing), 0o600); err != nil {
		t.Fatal(err)
	}
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	logPath := fakeBridgeNft(t, isoChain, bridgeChainListing(isoChain, "vethold"),
		fmt.Sprintf(`"list chain netdev coi %s") cat %q ;;`, bootChain, bootPath))

	if err := ApplyBootIsolation(c, config.NetworkModeRestricted); err != nil {
		t.Fatal(err)
	}
	calls := readCalls(t, logPath)
	for _, want := range []string{
		"delete chain netdev coi " + bootChain,
		"delete chain bridge coi " + isoChain,
		`hook ingress device "lo"`,
		`iifname "lo" counter drop`,
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in script:\n%s", want, calls)
		}
	}
}

// Removing the chain tolerates a chain (or table) that is not there.
func TestRemoveBridgeIsolation(t *testing.T) {
	const c = "coi-iso-test-rm"
	logPath := fakeBridgeNft(t, bridgeIsolationChain(c), "")
	if err := RemoveBridgeIsolation(c); err != nil {
		t.Fatal(err)
	}
	if calls := readCalls(t, logPath); !strings.Contains(calls, "delete chain bridge coi "+bridgeIsolationChain(c)) {
		t.Errorf("no delete, got:\n%s", calls)
	}
}

// Open mode removes a bridge isolation chain left on the container's veth (a
// restricted session that ended without teardown, or the boot block), so a
// container reused in open mode is not cut off from its bridge.
func TestSetupForContainer_OpenRemovesBridgeIsolation(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "coi-iso-open-1"
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	logPath := fakeBridgeNft(t, bridgeIsolationChain(c), bridgeChainListing(bridgeIsolationChain(c), "lo"))
	fakeIncus(t)
	off := false
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &off}, logger.NewDiscard())
	if err := m.SetupForContainer(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if calls := readCalls(t, logPath); !strings.Contains(calls, "delete chain bridge coi "+bridgeIsolationChain(c)) {
		t.Errorf("open mode must remove the bridge isolation chain, got:\n%s", calls)
	}
}
