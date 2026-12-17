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

func TestHairpinCmds(t *testing.T) {
	got := joinCmds(hairpinCmds("coi-hp-coi-abc-1", "10.0.0.2", "incusbr0"))
	want := []string{
		"add table bridge coi",
		"add chain bridge coi coi-hp-coi-abc-1 { type filter hook output priority filter ; policy accept ; }",
		`add rule bridge coi coi-hp-coi-abc-1 ip saddr 10.0.0.2 meta obrname "incusbr0" counter drop comment "coi-hp-coi-abc-1"`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// hairpinListing is how nft lists the chain for ip on incusbr0.
func hairpinListing(chain, ip string) string {
	return hairpinListingOn(chain, ip, "incusbr0")
}

func hairpinListingOn(chain, ip, bridge string) string {
	return fmt.Sprintf(`table bridge coi {
	chain %[1]s {
		type filter hook output priority filter; policy accept;
		ip saddr %[2]s meta obrname "%[3]s" counter packets 0 bytes 0 drop comment "%[1]s"
	}
}
`, chain, ip, bridge)
}

func TestHairpinInPlace(t *testing.T) {
	listing := hairpinListing("coi-hp-c", "10.0.0.2")
	if !hairpinInPlace(listing, "10.0.0.2", "incusbr0") {
		t.Error("the chain for the current address must be in place")
	}
	// 10.0.0.2 is a prefix of 10.0.0.20: the match must not take one for the other.
	if hairpinInPlace(listing, "10.0.0.20", "incusbr0") || hairpinInPlace(hairpinListing("coi-hp-c", "10.0.0.20"), "10.0.0.2", "incusbr0") {
		t.Error("a chain for another address must not be in place")
	}
	// Nor one for another bridge (the container moved networks).
	if hairpinInPlace(listing, "10.0.0.2", "coibr1") || hairpinInPlace(hairpinListingOn("coi-hp-c", "10.0.0.2", "incusbr"), "10.0.0.2", "incusbr0") {
		t.Error("a chain for another bridge must not be in place")
	}
}

func TestParseBridgeChainContainers_Hairpin(t *testing.T) {
	output := hairpinListing("coi-hp-coi-abc-1", "10.0.0.2") + bridgeChainListing("coi-iso-coi-abc-1", "veth0") +
		hairpinListing("coi-hp-coi-def-2", "10.0.0.3")
	if got, want := parseBridgeIsolationContainers(output), []string{"coi-abc-1", "coi-def-2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// A new container gets the chain; one already for the current address is left
// alone; one for another address is replaced in the same transaction.
func TestApplyHairpinBlock(t *testing.T) {
	const c = "coi-hp-test-1"
	chain := hairpinChain(c)
	for _, tc := range []struct {
		name, listing string
		want          []string // script lines, in order; nil: no script
	}{
		{"new", "", []string{"add table bridge coi", "add chain bridge coi " + chain, `ip saddr 10.0.0.2 meta obrname "incusbr0" counter drop`}},
		{"in place", hairpinListing(chain, "10.0.0.2"), nil},
		{"other bridge", hairpinListingOn(chain, "10.0.0.2", "coibr1"), []string{
			"delete chain bridge coi " + chain, "add table bridge coi", "add chain bridge coi " + chain, `ip saddr 10.0.0.2 meta obrname "incusbr0" counter drop`,
		}},
		{"other address", hairpinListing(chain, "10.0.0.9"), []string{
			"delete chain bridge coi " + chain, "add table bridge coi", "add chain bridge coi " + chain, `ip saddr 10.0.0.2 meta obrname "incusbr0" counter drop`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeBridgeNft(t, chain, tc.listing)
			if err := applyHairpinBlock(c, "10.0.0.2", "incusbr0"); err != nil {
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

// Anything but an IPv4 address never reaches an nft rule.
func TestApplyHairpinBlock_RefusesBadAddress(t *testing.T) {
	for _, ip := range []string{"", "10.0.0.2 accept", "fd00::2", "not-an-ip"} {
		if err := applyHairpinBlock("c", ip, "incusbr0"); err == nil {
			t.Errorf("address %q must be refused", ip)
		}
	}
	for _, bridge := range []string{"", `br" accept`, "br 0", "averyveryverylongname"} {
		if err := applyHairpinBlock("c", "10.0.0.2", bridge); err == nil {
			t.Errorf("bridge %q must be refused", bridge)
		}
	}
}

// Open mode installs the hairpin chain (an open container could otherwise
// route into a restricted sibling) and still removes a stale bridge isolation
// chain.
func TestSetupForContainer_OpenInstallsHairpinBlock(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "coi-hp-open-1"
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	logPath := fakeBridgeNft(t, hairpinChain(c), "")
	fakeIncus(t)
	off := false
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &off}, logger.NewDiscard())
	if err := m.SetupForContainer(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	calls := readCalls(t, logPath)
	if !strings.Contains(calls, `ip saddr 10.0.0.2 meta obrname "incusbr0" counter drop`) {
		t.Errorf("open mode must install the hairpin chain, got:\n%s", calls)
	}
	if strings.Contains(calls, "delete chain bridge coi "+hairpinChain(c)) {
		t.Errorf("open mode must keep the hairpin chain, got:\n%s", calls)
	}
}

// coi run's open-mode block removes the hairpin chain on teardown.
func TestOpenMetadataBlockTeardown_RemovesHairpinBlock(t *testing.T) {
	const c = "coi-hp-run-1"
	logPath := fakeBridgeNft(t, hairpinChain(c), "")
	b := &OpenMetadataBlock{ip: "10.0.0.2", name: c}
	_ = b.Teardown(context.Background(), c)
	if calls := readCalls(t, logPath); !strings.Contains(calls, "delete chain bridge coi "+hairpinChain(c)) {
		t.Errorf("teardown must remove the hairpin chain, got:\n%s", calls)
	}
}

// fakeBootBlockNft puts a `sudo` on PATH that logs every nft call and fails
// `delete chain netdev coi coi-boot-*` with a permission error when failDelete.
func fakeBootBlockNft(t *testing.T, failDelete bool) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	fail := ""
	if failDelete {
		fail = `"delete chain netdev coi coi-boot-"*) echo "Error: Operation not permitted" >&2; exit 1 ;;`
	}
	script := fmt.Sprintf(`#!/bin/sh
shift 2
echo "$*" >> %q
case "$*" in
"-f -") cat >> %q ;;
%s
"list chain bridge coi"*) echo "Error: No such file or directory" >&2; exit 1 ;;
esac
exit 0
`, logPath, logPath, fail)
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := SudoEnabled()
	SetSudoAllowed(true)
	t.Cleanup(func() { SetSudoAllowed(prev) })
	return logPath
}

// Open mode lifts the boot block by deleting its chain, and a failed removal is
// an ERROR returned to the session: the block drops every IPv4 packet, so a
// log-only warning left the guest with no network and a session that looked up.
func TestSetupForContainer_OpenBootBlockRemoval(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	for _, tc := range []struct {
		name       string
		failDelete bool
	}{{"removed", false}, {"removal fails", true}} {
		t.Run(tc.name, func(t *testing.T) {
			c := "coi-bb-open-" + strings.ReplaceAll(tc.name, " ", "-")
			instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
			t.Cleanup(func() { instanceNetCache.Delete(c) })
			logPath := fakeBootBlockNft(t, tc.failDelete)
			fakeIncus(t)
			off := false
			m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &off}, logger.NewDiscard())
			err := m.SetupForContainer(context.Background(), c)
			if got := readCalls(t, logPath); !strings.Contains(got, "delete chain netdev coi coi-boot-"+c+"\n") {
				t.Errorf("the boot block chain of %s was not deleted:\n%s", c, got)
			}
			if tc.failDelete {
				if err == nil || !strings.Contains(err.Error(), "boot network block") || !strings.Contains(err.Error(), c) {
					t.Fatalf("err = %v, want the boot block removal error naming %s", err, c)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
