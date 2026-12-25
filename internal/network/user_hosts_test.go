package network

import (
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// TestCheckHostPortsEnforceable pins that a per-host ports scope is refused
// (fail-closed) exactly when the mode/class combination cannot enforce it, and
// allowed when it can — so a user never gets a silently-ignored port cap.
func TestCheckHostPortsEnforceable(t *testing.T) {
	withPorts := func(ip string, ports ...int) config.HostEntry {
		if len(ports) == 0 {
			ports = []int{443}
		}
		return config.HostEntry{IP: ip, Hostnames: []string{"h.local"}, Ports: ports}
	}
	noPorts := func(ip string) config.HostEntry {
		return config.HostEntry{IP: ip, Hostnames: []string{"h.local"}}
	}
	const noLocal, withLocal = false, true
	cases := []struct {
		name         string
		mode         config.NetworkMode
		local        bool
		entry        config.HostEntry
		allowedPorts []int
		wantErr      bool
	}{
		{"no ports is fine for a public host", config.NetworkModeRestricted, noLocal, noPorts("8.8.8.8"), nil, false},
		{"restricted + private enforces", config.NetworkModeRestricted, noLocal, withPorts("192.168.1.50"), nil, false},
		{"restricted + private without ports is fine", config.NetworkModeRestricted, noLocal, noPorts("10.0.0.5"), nil, false},
		{"allowlist + public enforces", config.NetworkModeAllowlist, noLocal, withPorts("1.1.1.1"), nil, false},
		{"restricted + public cannot", config.NetworkModeRestricted, noLocal, withPorts("1.1.1.1"), nil, true},
		{"open mode cannot", config.NetworkModeOpen, noLocal, withPorts("192.168.1.50"), nil, true},

		// allowlist + private, no allow_local_network_access: a targeted accept that
		// must be port-scoped and must not reopen DNS.
		{"allowlist + private with ports enforces", config.NetworkModeAllowlist, noLocal, withPorts("10.50.0.100"), nil, false},
		{"allowlist + private inherits allowed_ports", config.NetworkModeAllowlist, noLocal, noPorts("10.50.0.100"), []int{443}, false},
		{"allowlist + private with no scope at all is refused", config.NetworkModeAllowlist, noLocal, noPorts("10.50.0.100"), nil, true},
		{"allowlist + private on 53 is refused", config.NetworkModeAllowlist, noLocal, withPorts("10.50.0.100", 443, 53), nil, true},
		{"allowlist + private inheriting 53 is refused", config.NetworkModeAllowlist, noLocal, noPorts("10.50.0.100"), []int{53, 443}, true},
		{"allowlist + private on 853 (DoT) is refused", config.NetworkModeAllowlist, noLocal, withPorts("10.50.0.100", 443, 853), nil, true},

		// allowlist + private WITH allow_local_network_access: the LAN accept covers
		// it, so a per-host scope cannot narrow anything.
		{"allowlist + local access + private without ports is fine", config.NetworkModeAllowlist, withLocal, noPorts("192.168.1.50"), nil, false},
		{"allowlist + local access + private with ports cannot", config.NetworkModeAllowlist, withLocal, withPorts("192.168.1.50"), nil, true},

		// 100.64.0.0/10 (Tailscale, CGNAT) follows the private rules.
		{"restricted + shared address space enforces", config.NetworkModeRestricted, noLocal, withPorts("100.101.1.2"), nil, false},
		{"allowlist + shared address space with no scope is refused", config.NetworkModeAllowlist, noLocal, noPorts("100.101.1.2"), nil, true},
		{"allowlist + shared address space on 53 is refused", config.NetworkModeAllowlist, noLocal, withPorts("100.100.100.100", 53), nil, true},
		{"allowlist + local access + shared address space with ports cannot", config.NetworkModeAllowlist, withLocal, withPorts("100.101.1.2"), nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkHostPortsEnforceable(c.mode, c.local, c.entry, c.allowedPorts)
			if (err != nil) != c.wantErr {
				t.Fatalf("checkHostPortsEnforceable(%s, local=%v, %s, %v) err = %v, wantErr %v",
					c.mode, c.local, c.entry.IP, c.allowedPorts, err, c.wantErr)
			}
		})
	}
}

// A [[network.hosts]] private-IP entry punches a targeted accept at the head of
// the coi forward chain. Without a port cap that is the historic all-protocol
// hole; with allowed_ports set the accept MUST be scoped to those dports, or a
// host entry silently reopens the full port range (SSH/DB/admin) on a LAN box —
// exactly the lateral-movement the egress cap exists to prevent.
func TestContainerAcceptRuleArgs(t *testing.T) {
	const c, d = "10.1.2.3", "192.168.1.50"
	joined := func(a []string) string { return strings.Join(a, " ") }

	t.Run("no cap keeps the all-protocol accept", func(t *testing.T) {
		got := joined(containerAcceptRuleArgs(c, d, nil))
		want := `insert rule ip coi forward ip saddr 10.1.2.3 ip daddr 192.168.1.50/32 accept comment "coi-10.1.2.3"`
		if got != want {
			t.Fatalf("unscoped rule mismatch:\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("cap scopes the accept to allowed dports", func(t *testing.T) {
		got := joined(containerAcceptRuleArgs(c, d, []int{80, 443}))
		// The l4 match must sit between the daddr and the accept verb so the host is
		// reachable ONLY on the capped ports.
		want := `insert rule ip coi forward ip saddr 10.1.2.3 ip daddr 192.168.1.50/32 ` +
			`meta l4proto { tcp, udp } th dport { 80, 443 } accept comment "coi-10.1.2.3"`
		if got != want {
			t.Fatalf("scoped rule mismatch:\n got: %s\nwant: %s", got, want)
		}
		if strings.Contains(got, "th dport { 80, 443 } accept") == false {
			t.Errorf("port set must immediately precede accept, got: %s", got)
		}
	})

	t.Run("a capped host is not reachable on an un-listed port", func(t *testing.T) {
		got := joined(containerAcceptRuleArgs(c, d, []int{443}))
		if strings.Contains(got, "22") {
			t.Errorf("cap=[443] must not mention port 22 (SSH): %s", got)
		}
		if !strings.Contains(got, "dport { 443 }") {
			t.Errorf("cap=[443] should render a single-port set: %s", got)
		}
	})
}

func TestClassifyHostIP(t *testing.T) {
	cases := map[string]hostIPClass{
		"1.2.3.4":         hostPublic,
		"8.8.8.8":         hostPublic,
		"10.0.0.5":        hostPrivate,
		"172.16.0.1":      hostPrivate,
		"192.168.1.1":     hostPrivate,
		"100.64.0.1":      hostPrivate,
		"100.127.255.255": hostPrivate,
		"100.63.255.255":  hostPublic,
		"100.128.0.1":     hostPublic,
		"169.254.169.254": hostMetadata,
		"169.254.0.1":     hostMetadata,
	}
	for ip, want := range cases {
		if got := classifyHostIP(ip); got != want {
			t.Errorf("classifyHostIP(%s) = %d, want %d", ip, got, want)
		}
	}
}

func TestCheckHostReachable(t *testing.T) {
	// allowlist: public and private reachable (private via a targeted accept or
	// allow_local_network_access — the port scope is checkHostPortsEnforceable's
	// call, see coipond/coi#605); metadata refused.
	for _, ip := range []string{"1.2.3.4", "10.0.0.5", "192.168.1.50"} {
		if err := checkHostReachable(config.NetworkModeAllowlist, ip); err != nil {
			t.Errorf("allowlist %s should be reachable: %v", ip, err)
		}
	}
	if err := checkHostReachable(config.NetworkModeAllowlist, "169.254.169.254"); err == nil {
		t.Error("allowlist metadata must be refused")
	}

	// restricted: public + private reachable (private via targeted allow), metadata refused.
	if err := checkHostReachable(config.NetworkModeRestricted, "10.0.0.5"); err != nil {
		t.Errorf("restricted private should be reachable: %v", err)
	}
	if err := checkHostReachable(config.NetworkModeRestricted, "169.254.169.254"); err == nil {
		t.Error("restricted metadata must be refused")
	}
	// open: anything goes.
	for _, ip := range []string{"10.0.0.5", "169.254.169.254", "1.2.3.4"} {
		if err := checkHostReachable(config.NetworkModeOpen, ip); err != nil {
			t.Errorf("open should allow %s: %v", ip, err)
		}
	}
}

func TestRenderAndParseUserHostsBlock_RoundTrip(t *testing.T) {
	entries := []config.HostEntry{
		{IP: "10.0.0.5", Hostnames: []string{"db.internal", "cache.internal"}},
		{IP: "1.2.3.4", Hostnames: []string{"api.example"}},
	}
	block := renderUserHostsBlock(entries)

	// Parse it back out of a realistic /etc/hosts, with lines around the block.
	hostsFile := "127.0.0.1 localhost\n" + block + "\n1.1.1.1 other\n"
	got := parseUserHostsBlock(hostsFile)
	if len(got) != 2 {
		t.Fatalf("round-trip parsed %d entries, want 2: %+v", len(got), got)
	}
	// render sorts by IP: "1.2.3.4" < "10.0.0.5" (string order)
	if got[0].IP != "1.2.3.4" || got[1].IP != "10.0.0.5" {
		t.Errorf("unexpected IPs/order: %+v", got)
	}
	if len(got[1].Hostnames) != 2 {
		t.Errorf("db entry should keep both hostnames: %+v", got[1])
	}
}

func TestParseUserHostsBlock_NoBlock(t *testing.T) {
	if got := parseUserHostsBlock("127.0.0.1 localhost\n1.1.1.1 x\n"); len(got) != 0 {
		t.Errorf("a file with no coi block must parse to nothing, got %+v", got)
	}
}

func TestMergeHostEntry(t *testing.T) {
	// Same IP → union hostnames (no duplicate).
	base := []config.HostEntry{{IP: "10.0.0.5", Hostnames: []string{"db"}}}
	m := mergeHostEntry(base, config.HostEntry{IP: "10.0.0.5", Hostnames: []string{"db", "cache"}})
	if len(m) != 1 || len(m[0].Hostnames) != 2 {
		t.Errorf("same-IP merge should union hostnames, got %+v", m)
	}

	// New IP → append.
	base2 := []config.HostEntry{{IP: "10.0.0.5", Hostnames: []string{"db"}}}
	m2 := mergeHostEntry(base2, config.HostEntry{IP: "1.2.3.4", Hostnames: []string{"api"}})
	if len(m2) != 2 {
		t.Errorf("new-IP merge should append, got %+v", m2)
	}
}

// Session setup reconciles the user-hosts block with the config. With no
// [[network.hosts]] entries and the container recorded clean it must not exec
// into the container: that path runs on every session start.
func TestApplyUserHosts_KnownCleanNoExec(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := defaultCacheManager().MarkHostsClean("c1"); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncus(t)
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, logger.NewDiscard())
	if err := m.applyUserHosts("c1"); err != nil {
		t.Fatal(err)
	}
	if calls := readCalls(t, logPath); strings.Contains(calls, "exec") {
		t.Errorf("setup without entries on a known-clean container must not exec, got:\n%s", calls)
	}
}

// A container with neither state record has an unknown block (created before
// the records existed): the first entry-free setup clears it once and records
// it clean; later entry-free setups do not exec.
func TestApplyUserHosts_UnknownStateClearsOnce(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeIncus(t)
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, logger.NewDiscard())
	if err := m.applyUserHosts("c1"); err != nil {
		t.Fatal(err)
	}
	calls := readCalls(t, logPath)
	if !strings.Contains(calls, userHostsBeginMarker+"\n"+userHostsEndMarker) {
		t.Errorf("setup with unknown state must clear the user-hosts block, got:\n%s", calls)
	}
	if clean, err := defaultCacheManager().HasHostsClean("c1"); err != nil || !clean {
		t.Errorf("the clear must record the block clean (clean=%v err=%v)", clean, err)
	}
	if err := m.applyUserHosts("c1"); err != nil {
		t.Fatal(err)
	}
	if after := readCalls(t, logPath); after != calls {
		t.Errorf("the second entry-free setup must not exec, got:\n%s", after)
	}
}

// With the dirty marker set, a setup without configured entries clears the
// block, consumes the dirty marker and records the block clean.
func TestApplyUserHosts_MarkerClearsBlock(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := defaultCacheManager().MarkHostsDirty("c1"); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncus(t)
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, logger.NewDiscard())
	if err := m.applyUserHosts("c1"); err != nil {
		t.Fatal(err)
	}
	calls := readCalls(t, logPath)
	if !strings.Contains(calls, userHostsBeginMarker+"\n"+userHostsEndMarker) {
		t.Errorf("setup with the marker set must clear the user-hosts block, got:\n%s", calls)
	}
	if dirty, err := defaultCacheManager().HasHostsDirty("c1"); err != nil || dirty {
		t.Errorf("the clear must consume the dirty marker (dirty=%v err=%v)", dirty, err)
	}
	if clean, err := defaultCacheManager().HasHostsClean("c1"); err != nil || !clean {
		t.Errorf("the clear must record the block clean (clean=%v err=%v)", clean, err)
	}
}

// The clear must also run through the full SetupForContainer path (coi shell,
// coi container start/launch): setup-start code that consumed the dirty
// marker before the reconcile would hide the block from the clear, and the
// direct applyUserHosts tests above cannot see that.
func TestSetupForContainer_OpenClearsUserHostsBlock(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeForwardHost(t, nftIptables, openFallbackHost)
	incusLog := containerNetIncus(t, "uh-open-1", "incusbr0")
	if err := defaultCacheManager().MarkHostsDirty("uh-open-1"); err != nil {
		t.Fatal(err)
	}
	off := false
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &off}, logger.NewDiscard())
	if err := m.SetupForContainer(t.Context(), "uh-open-1"); err != nil {
		t.Fatal(err)
	}
	if calls := readCalls(t, incusLog); !strings.Contains(calls, userHostsBeginMarker+"\n"+userHostsEndMarker) {
		t.Errorf("open-mode setup with the marker set must clear the user-hosts block, got:\n%s", calls)
	}
}

// The same through the restricted tail of SetupForContainer.
func TestSetupForContainer_RestrictedClearsUserHostsBlock(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	t.Setenv("HOME", t.TempDir())
	const c = "coi-uh-restricted-1"
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	// Restricted mode needs the network's gateway, which the fake incus does not answer.
	gatewayMu.Lock()
	prevGateways := gatewayByNetwork
	gatewayByNetwork = map[string]string{"incusbr0": "10.0.0.1"}
	gatewayMu.Unlock()
	t.Cleanup(func() {
		gatewayMu.Lock()
		gatewayByNetwork = prevGateways
		gatewayMu.Unlock()
	})
	fakeForwardHost(t, nftIptables, "")
	incusLog := fakeIncusInstance(t, c, "10.0.0.2")
	if err := defaultCacheManager().MarkHostsDirty(c); err != nil {
		t.Fatal(err)
	}
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, logger.NewDiscard())
	if err := m.SetupForContainer(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if calls := readCalls(t, incusLog); !strings.Contains(calls, userHostsBeginMarker+"\n"+userHostsEndMarker) {
		t.Errorf("restricted setup with the marker set must clear the user-hosts block, got:\n%s", calls)
	}
}

// Writing the configured entries marks the block dirty (replacing a clean
// record), so a later setup that configures none reconciles them.
func TestApplyUserHosts_WritesConfiguredEntries(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := defaultCacheManager().MarkHostsClean("c1"); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncus(t)
	m := NewManager(&config.NetworkConfig{
		Mode:  config.NetworkModeOpen,
		Hosts: []config.HostEntry{{IP: "10.0.0.5", Hostnames: []string{"db.internal"}}},
	}, logger.NewDiscard())
	if err := m.applyUserHosts("c1"); err != nil {
		t.Fatal(err)
	}
	calls := readCalls(t, logPath)
	if !strings.Contains(calls, "10.0.0.5\tdb.internal") {
		t.Errorf("setup must write the configured entry, got:\n%s", calls)
	}
	if dirty, err := defaultCacheManager().HasHostsDirty("c1"); err != nil || !dirty {
		t.Errorf("writing configured entries must mark the block dirty (dirty=%v err=%v)", dirty, err)
	}
	if clean, err := defaultCacheManager().HasHostsClean("c1"); err != nil || clean {
		t.Errorf("marking dirty must remove the clean record (clean=%v err=%v)", clean, err)
	}
}

// `coi hosts add` marks the block dirty, which is what makes a later
// entry-free session setup clear the entry again (its session scope).
func TestAddUserHost_MarksBlock(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeIncusInstance(t, "c1", "10.0.0.2")
	if err := defaultCacheManager().MarkHostsClean("c1"); err != nil {
		t.Fatal(err)
	}
	prev := SudoEnabled()
	SetSudoAllowed(false)
	t.Cleanup(func() { SetSudoAllowed(prev) })
	entry := config.HostEntry{IP: "8.8.8.8", Hostnames: []string{"dns.test"}}
	if err := AddUserHost("c1", config.NetworkModeOpen, false, false, entry, nil); err != nil {
		t.Fatal(err)
	}
	if dirty, err := defaultCacheManager().HasHostsDirty("c1"); err != nil || !dirty {
		t.Errorf("`coi hosts add` must mark the block dirty (dirty=%v err=%v)", dirty, err)
	}
	if clean, err := defaultCacheManager().HasHostsClean("c1"); err != nil || clean {
		t.Errorf("marking dirty must remove the clean record (clean=%v err=%v)", clean, err)
	}
}

// Removing the last entry records the block clean: the state record must
// track the block's shape (the fake exec reads an empty block).
func TestRemoveUserHost_EmptyBlockRecordsClean(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeIncusInstance(t, "c1", "10.0.0.2")
	if err := defaultCacheManager().MarkHostsDirty("c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveUserHost("c1", []string{"gone.test"}); err != nil {
		t.Fatal(err)
	}
	if dirty, err := defaultCacheManager().HasHostsDirty("c1"); err != nil || dirty {
		t.Errorf("emptying the block must consume the dirty marker (dirty=%v err=%v)", dirty, err)
	}
	if clean, err := defaultCacheManager().HasHostsClean("c1"); err != nil || !clean {
		t.Errorf("emptying the block must record it clean (clean=%v err=%v)", clean, err)
	}
}

// UserHostsMayBePresent is the publish guard's question: dirty or unknown
// says the block may hold entries, clean says it does not.
func TestUserHostsMayBePresent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	may, err := UserHostsMayBePresent("c-unknown")
	if err != nil || !may {
		t.Errorf("unknown state must say the block may be present (may=%v err=%v)", may, err)
	}
	if err := defaultCacheManager().MarkHostsClean("c-clean"); err != nil {
		t.Fatal(err)
	}
	if may, err := UserHostsMayBePresent("c-clean"); err != nil || may {
		t.Errorf("clean must say the block is absent (may=%v err=%v)", may, err)
	}
	if err := defaultCacheManager().MarkHostsDirty("c-dirty"); err != nil {
		t.Fatal(err)
	}
	if may, err := UserHostsMayBePresent("c-dirty"); err != nil || !may {
		t.Errorf("dirty must say the block may be present (may=%v err=%v)", may, err)
	}
}

// containerHostAccessOpen reads the host's openness from the container's
// input chain: a catch-all reject closes it, port-matched rejects (the DNS
// block), other containers' rules, and no rules at all (allow_host_access at
// setup, or a container predating the chain) leave it open, and an unreadable
// chain is no answer at all.
func TestContainerHostAccessOpen(t *testing.T) {
	for _, tc := range []struct {
		name       string
		input      string
		fail       nftFakeFailures
		wantOpen   bool
		wantAnswer bool
	}{
		{"reject closes", staleInputListing, nftFakeFailures{}, false, true},
		{"catch-all after DNS rejects closes", closedAllowlistInputListing, nftFakeFailures{}, false, true},
		{"accepts only opens", openInputListing, nftFakeFailures{}, true, true},
		{"DNS rejects do not close", dnsRejectsInputListing, nftFakeFailures{}, true, true},
		{"another container's reject is none", otherContainerInputListing, nftFakeFailures{}, true, true},
		{"no chain opens", "", nftFakeFailures{}, true, true},
		{"unreadable is no answer", "", nftFakeFailures{list: true}, false, false},
		{"unreadable with a chain is no answer", closedAllowlistInputListing, nftFakeFailures{list: true}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.fail == (nftFakeFailures{}) {
				fakeNftSudo(t, "", tc.input)
			} else {
				fakeNftSudoFailing(t, tc.fail)
			}
			open, ok := containerHostAccessOpen("10.0.0.2")
			if open != tc.wantOpen || ok != tc.wantAnswer {
				t.Errorf("open=%v ok=%v, want open=%v ok=%v", open, ok, tc.wantOpen, tc.wantAnswer)
			}
		})
	}
}

// `coi hosts add` judges a closed host address by the container's rules, not
// the caller's config: the rules say whether the warning is true.
func TestAddUserHost_ClosedHostWarning(t *testing.T) {
	c := "coi-uh-closed"
	fakeRecordEnv(t)
	stubHostAddrs(t, "203.0.113.9")
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	entry := config.HostEntry{IP: "203.0.113.9", Hostnames: []string{"h"}}
	const closed = "names an address of this host and opens no port on it"

	fakeNftSudo(t, "", closedAllowlistInputListing)
	warnings := captureNetWarnings(t)
	if err := AddUserHost(c, config.NetworkModeAllowlist, false, false, entry, nil); err != nil {
		t.Fatal(err)
	}
	if w := warnings(); !strings.Contains(w, closed) {
		t.Errorf("a closed host address must be warned about:\n%s", w)
	}

	// The container was launched with allow_host_access: its chain holds only
	// blockDNS's port-53 rejects, which do not close the host. The warning
	// would be false, even with a caller config that still says off.
	fakeNftSudo(t, "", dnsRejectsInputListing)
	warnings = captureNetWarnings(t)
	if err := AddUserHost(c, config.NetworkModeAllowlist, false, false, entry, nil); err != nil {
		t.Fatal(err)
	}
	if w := warnings(); strings.Contains(w, closed) {
		t.Errorf("the container's rules open the host, the warning is false:\n%s", w)
	}

	// The reverse: a caller config that says on must not hide the true
	// warning of a container whose rules keep the host closed.
	fakeNftSudo(t, "", closedAllowlistInputListing)
	warnings = captureNetWarnings(t)
	if err := AddUserHost(c, config.NetworkModeAllowlist, false, true, entry, nil); err != nil {
		t.Fatal(err)
	}
	if w := warnings(); !strings.Contains(w, closed) {
		t.Errorf("a stale allow_host_access must not hide a true warning:\n%s", w)
	}

	// The chain cannot be read (broken nft): the caller's config decides.
	fakeNftSudoFailing(t, nftFakeFailures{list: true})
	warnings = captureNetWarnings(t)
	if err := AddUserHost(c, config.NetworkModeAllowlist, false, false, entry, nil); err != nil {
		t.Fatal(err)
	}
	if w := warnings(); !strings.Contains(w, closed) {
		t.Errorf("with no answer from the rules the caller's off must warn:\n%s", w)
	}
	fakeNftSudoFailing(t, nftFakeFailures{list: true})
	warnings = captureNetWarnings(t)
	if err := AddUserHost(c, config.NetworkModeAllowlist, false, true, entry, nil); err != nil {
		t.Fatal(err)
	}
	if w := warnings(); strings.Contains(w, closed) {
		t.Errorf("with no answer from the rules the caller's on must not warn:\n%s", w)
	}
}

// Setup hands its own allow_host_access to the entry firewall: with it on the
// closed-entry warning is false and must not reach the session log.
func TestApplyUserHosts_HostAccessWarning(t *testing.T) {
	c := "coi-uh-access"
	fakeRecordEnv(t)
	stubHostAddrs(t, "203.0.113.9")
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	fakeNftSudo(t, "", "")
	hosts := []config.HostEntry{{IP: "203.0.113.9", Hostnames: []string{"h"}}}
	const closed = "names an address of this host and opens no port on it"

	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeRestricted, Hosts: hosts}, logger.NewDiscard())
	warnings := captureNetWarnings(t)
	if err := m.applyUserHosts(c); err != nil {
		t.Fatal(err)
	}
	if w := warnings(); !strings.Contains(w, closed) {
		t.Errorf("a closed host address must be warned about:\n%s", w)
	}

	on := true
	m = NewManager(&config.NetworkConfig{Mode: config.NetworkModeRestricted, AllowHostAccess: &on, Hosts: hosts}, logger.NewDiscard())
	warnings = captureNetWarnings(t)
	if err := m.applyUserHosts(c); err != nil {
		t.Fatal(err)
	}
	if w := warnings(); strings.Contains(w, closed) {
		t.Errorf("allow_host_access opens the host, the warning is false:\n%s", w)
	}
}

// The setup path judges each configured entry by the flag it passes: a closed
// host address with allow_host_access on must not warn, whatever the caller
// does with the result afterwards.
func TestApplyUserHosts_ClosedHostAccessOnNoWarn(t *testing.T) {
	c := "coi-uh-on"
	fakeRecordEnv(t)
	stubHostAddrs(t, "203.0.113.9")
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })
	fakeNftSudo(t, "", "")
	warnings := captureNetWarnings(t)
	err := ApplyUserHosts(c, config.NetworkModeRestricted, false, true,
		[]config.HostEntry{{IP: "203.0.113.9", Hostnames: []string{"h"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w := warnings(); strings.Contains(w, "opens no port on it") {
		t.Errorf("allow_host_access opens the host, the warning is false:\n%s", w)
	}
}
