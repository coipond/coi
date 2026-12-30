package network

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// ptrs is a helper for the *bool fields of a NetworkConfig.
func ptrs(t *testing.T, cfg *config.NetworkConfig) (blockPrivate, blockMetadata, allowLocal, allowHost bool) {
	t.Helper()
	return config.BoolVal(cfg.BlockPrivateNetworks), config.BoolVal(cfg.BlockMetadataEndpoint),
		config.BoolVal(cfg.AllowLocalNetworkAccess), config.BoolVal(cfg.AllowHostAccess)
}

func TestBuildPolicy(t *testing.T) {
	on, off := true, false

	t.Run("restricted keeps the user's settings", func(t *testing.T) {
		cfg := &config.NetworkConfig{
			Mode:                  config.NetworkModeRestricted,
			BlockPrivateNetworks:  &off,
			BlockMetadataEndpoint: &on,
			Hosts:                 []config.HostEntry{{IP: "10.0.0.1", Hostnames: []string{"x"}}},
		}
		got := BuildPolicy(cfg)
		if got.Mode != config.NetworkModeRestricted {
			t.Errorf("mode = %q", got.Mode)
		}
		if config.BoolVal(got.BlockPrivateNetworks) {
			t.Error("block_private_networks = false must stand")
		}
		if !config.BoolVal(got.BlockMetadataEndpoint) {
			t.Error("block_metadata_endpoint = true must stand")
		}
		if len(got.Hosts) != 0 {
			t.Errorf("[[network.hosts]] must be dropped (they would be baked into the image): %v", got.Hosts)
		}
	})

	t.Run("empty mode builds restricted", func(t *testing.T) {
		if got := BuildPolicy(&config.NetworkConfig{}); got.Mode != config.NetworkModeRestricted {
			t.Errorf("mode = %q, want restricted", got.Mode)
		}
	})

	t.Run("nil config builds restricted with the default blocks", func(t *testing.T) {
		got := BuildPolicy(nil)
		if got.Mode != config.NetworkModeRestricted {
			t.Errorf("mode = %q, want restricted", got.Mode)
		}
		if !config.BoolVal(got.BlockPrivateNetworks) || !config.BoolVal(got.BlockMetadataEndpoint) {
			t.Error("the default policy blocks private networks and metadata")
		}
	})

	for _, mode := range []config.NetworkMode{config.NetworkModeAllowlist, config.NetworkModeNone} {
		t.Run(string(mode)+" builds restricted with both blocks forced on", func(t *testing.T) {
			cfg := &config.NetworkConfig{
				Mode:                    mode,
				AllowedDomains:          []string{"example.com"},
				DNSServers:              []string{"10.0.0.53"},
				AllowLocalNetworkAccess: &on,
				AllowHostAccess:         &on,
			}
			got := BuildPolicy(cfg)
			if got.Mode != config.NetworkModeRestricted {
				t.Errorf("mode = %q, want restricted", got.Mode)
			}
			bp, bm, al, ah := ptrs(t, got)
			if !bp || !bm {
				t.Errorf("private (%v) and metadata (%v) blocks must be forced on", bp, bm)
			}
			if al || ah {
				t.Errorf("allow_local_network_access (%v) and allow_host_access (%v) must be off", al, ah)
			}
			if got.AllowedDomains != nil || got.DNSServers != nil {
				t.Errorf("allowed_domains and dns_servers must be dropped: %v / %v", got.AllowedDomains, got.DNSServers)
			}
		})
	}

	t.Run("open and learn build open with the metadata setting", func(t *testing.T) {
		for _, mode := range []config.NetworkMode{config.NetworkModeOpen, config.NetworkModeLearn} {
			cfg := &config.NetworkConfig{Mode: mode, BlockMetadataEndpoint: &off}
			got := BuildPolicy(cfg)
			if got.Mode != config.NetworkModeOpen {
				t.Errorf("%q: mode = %q, want open", mode, got.Mode)
			}
			if config.BoolVal(got.BlockMetadataEndpoint) {
				t.Errorf("%q: block_metadata_endpoint must follow the user", mode)
			}
		}
	})

	t.Run("a port cap gains 80 and 443, an unset cap stays unset", func(t *testing.T) {
		cfg := &config.NetworkConfig{Mode: config.NetworkModeRestricted, AllowedPorts: []int{443}}
		got := BuildPolicy(cfg)
		if len(got.AllowedPorts) != 2 || !containsPort(got.AllowedPorts, 80) {
			t.Errorf("a cap of [443] must gain only 80: %v", got.AllowedPorts)
		}
		cfg.AllowedPorts = []int{22}
		got = BuildPolicy(cfg)
		if !containsPort(got.AllowedPorts, 80) || !containsPort(got.AllowedPorts, 443) || !containsPort(got.AllowedPorts, 22) {
			t.Errorf("a port cap must gain 80 and 443: %v", got.AllowedPorts)
		}
		if len(cfg.AllowedPorts) != 1 {
			t.Errorf("the caller's slice must not grow: %v", cfg.AllowedPorts)
		}
		if got := BuildPolicy(&config.NetworkConfig{Mode: config.NetworkModeRestricted}); len(got.AllowedPorts) != 0 {
			t.Errorf("an unset cap allows every port already: %v", got.AllowedPorts)
		}
	})

	t.Run("the untrusted pending domains are dropped", func(t *testing.T) {
		cfg := &config.NetworkConfig{
			Mode:           config.NetworkModeRestricted,
			PendingDomains: []config.PendingDomains{{Source: "/p", Domains: []string{"x.org"}}},
		}
		if got := BuildPolicy(cfg); got.PendingDomains != nil {
			t.Errorf("a source's pending allowed_domains must be dropped: %v", got.PendingDomains)
		}
	})

	t.Run("none has no port cap", func(t *testing.T) {
		cfg := &config.NetworkConfig{Mode: config.NetworkModeNone, AllowedPorts: []int{22}}
		if got := BuildPolicy(cfg); len(got.AllowedPorts) != 0 {
			t.Errorf("`none` ignores allowed_ports in a session, so its build has no cap: %v", got.AllowedPorts)
		}
	})

	t.Run("the input config is never modified", func(t *testing.T) {
		cfg := &config.NetworkConfig{
			Mode:           config.NetworkModeAllowlist,
			AllowedDomains: []string{"example.com"},
			Hosts:          []config.HostEntry{{IP: "10.0.0.1", Hostnames: []string{"x"}}},
		}
		BuildPolicy(cfg)
		if cfg.Mode != config.NetworkModeAllowlist || cfg.AllowedDomains == nil || cfg.Hosts == nil {
			t.Errorf("BuildPolicy modified the caller's config: %+v", cfg)
		}
	})
}

func containsPort(ports []int, want int) bool {
	for _, p := range ports {
		if p == want {
			return true
		}
	}
	return false
}

// A host without usable nft must not build in a mode whose blocks it cannot
// enforce: the build stops before any download, as a session start does. Open
// mode without the metadata block needs no rules and still builds.
func TestBuildNetwork_CheckNoNft(t *testing.T) {
	off := false
	on := true
	for _, tc := range []struct {
		name  string
		cfg   *config.NetworkConfig
		fails bool
	}{
		{"restricted", &config.NetworkConfig{Mode: config.NetworkModeRestricted, UseSudo: &off}, true},
		{"allowlist", &config.NetworkConfig{Mode: config.NetworkModeAllowlist, UseSudo: &off}, true},
		{"none", &config.NetworkConfig{Mode: config.NetworkModeNone, UseSudo: &off}, true},
		{"open with metadata block", &config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &on, UseSudo: &off}, true},
		{"open without metadata block", &config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &off, UseSudo: &off}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBuildNetwork(tc.cfg, "bn-check", logger.NewDiscard())
			err := b.Check()
			if (err != nil) != tc.fails {
				t.Fatalf("Check() = %v, want failure %v", err, tc.fails)
			}
		})
	}
}

// allowlist and none say once, in the build log, that the build runs
// restricted instead.
func TestBuildNetwork_RemapLog(t *testing.T) {
	var out []string
	log := logger.NewFunc(func(s string) { out = append(out, s) }, func(string) {})
	b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeAllowlist}, "bn-log", log)
	if b.Mode() != config.NetworkModeRestricted {
		t.Errorf("Mode() = %q, want restricted", b.Mode())
	}
	joined := strings.Join(out, "\n")
	if !strings.Contains(joined, "restricted mode") {
		t.Errorf("the remap must be logged once, got %q", joined)
	}

	out = nil
	NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, "bn-log2", log)
	if len(out) != 0 {
		t.Errorf("restricted needs no remap line, got %q", strings.Join(out, "\n"))
	}
}

// A boot block that cannot be installed fails the build in restricted mode
// and only warns in open mode, as a session launch does.
func TestBuildNetwork_BlockBootFailure(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Skip("no /sys/class/net/lo")
	}
	fakeNftScriptSudo(t, "zzz-nothing-matches-zzz")
	fakeIncus(t) // no veth: ApplyBootIsolation cannot place the block

	t.Run("restricted", func(t *testing.T) {
		b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, "bn-boot-r", logger.NewDiscard())
		if err := b.BlockBoot(); err == nil {
			t.Fatal("BlockBoot succeeded without a resolvable veth")
		}
	})
	t.Run("open warns", func(t *testing.T) {
		log, warns := collectLog()
		b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeOpen}, "bn-boot-o", log)
		if err := b.BlockBoot(); err != nil {
			t.Fatalf("open mode must only warn, got %v", err)
		}
		if !warnAbout(warns, "boot block not applied") {
			t.Errorf("the failed boot block must be reported, got %q", *warns)
		}
	})
}

// Teardown before BlockBoot or Apply ran makes no sudo call at all: cleanup
// also runs after a failed Check on a host without nft. The Manager is given a
// cached IP so a Teardown that ran would reach nft: only the guard keeps it
// silent.
func TestBuildNetwork_TeardownNoop(t *testing.T) {
	sudoLog := fakeBootSudo(t)
	b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, "bn-td-noop", logger.NewDiscard())
	b.nftUsable = true // pretend Check passed: Teardown must still stay silent
	b.m.containerIP = "10.0.0.9"

	b.Teardown()

	if got := sudoCalls(t, sudoLog); len(got) != 0 {
		t.Errorf("nothing was installed, Teardown ran sudo:\n%q", got)
	}
}

// fakeBootSudo is fakeNftScriptSudo with every sudo call logged as one line,
// so the argv-form `nft delete chain` removals are visible too.
func fakeBootSudo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> \"" + logPath + "\"\nshift 2\ncase \"$*\" in\n" +
		`"list chain bridge coi "*) echo "Error: No such file or directory" >&2; exit 1 ;;` + "\n" +
		`"list chain netdev coi "*) echo 'chain coi-seed { type filter hook ingress device "lo" priority -500; policy accept; }' ;;` + "\n" +
		`"-f -") s=$(cat); printf "%s\n" "$s" >> "` + logPath + `" ;;` + "\n" +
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

// seedNftContainer gives the build network a container with a lease on
// incusbr0 without a running Incus, after a containerNetIncus whose fake
// answers the remaining Incus lookups.
func seedNftContainer(t *testing.T, name string) {
	t.Helper()
	instanceNetCache.Store(name, instanceNet{ip: "10.0.0.2", veth: "lo", network: "incusbr0", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(name) })
}

// A restricted Apply that fails mid-way leaves the boot block in place (the
// container stays blocked); Teardown removes it together with the partial
// rules.
func TestBuildNetwork_RestrictedApplyFailureTeardown(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "bn-apply-fail"
	sudoLog := fakeBootSudo(t)
	containerNetIncus(t, c, "incusbr0") // no `network show` answer: the gateway lookup fails
	seedNftContainer(t, c)

	b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, c, logger.NewDiscard())
	if err := b.Check(); err != nil {
		t.Fatal(err)
	}
	if err := b.BlockBoot(); err != nil {
		t.Fatalf("BlockBoot: %v", err)
	}
	if err := b.Apply(context.Background()); err == nil {
		t.Fatal("Apply must fail when the gateway cannot be determined")
	}
	b.Teardown()

	joined := strings.Join(sudoCalls(t, sudoLog), "\n")
	if !strings.Contains(joined, "coi-boot-"+c) {
		t.Fatalf("the boot block must be installed and then removed, calls:\n%s", joined)
	}
	if !strings.Contains(joined, "delete chain netdev coi coi-boot-"+c) {
		t.Errorf("Teardown must delete the boot block, calls:\n%s", joined)
	}
}

// In open mode without a cached IP, teardownOpenContainer skips the Manager
// teardown; the boot block still must not outlive the build.
func TestBuildNetwork_OpenTeardownNoIPRemovesBootBlock(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "bn-open-td"
	sudoLog := fakeBootSudo(t)
	containerNetIncus(t, c, "incusbr0")
	seedNftContainer(t, c)
	// No Apply: the open teardown path must still lift the boot block.
	b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeOpen}, c, logger.NewDiscard())
	if err := b.Check(); err != nil {
		t.Fatal(err)
	}
	if err := b.BlockBoot(); err != nil {
		t.Fatalf("BlockBoot: %v", err)
	}
	b.Teardown()

	joined := strings.Join(sudoCalls(t, sudoLog), "\n")
	if !strings.Contains(joined, "delete chain netdev coi coi-boot-"+c) {
		t.Errorf("the boot block must be removed even without an IP, calls:\n%s", joined)
	}
}

// A successful Apply records no policy audit entry: the build container is a
// throwaway, not a session.
func TestBuildNetwork_ApplyWritesNoAuditRecord(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "bn-apply-audit"
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeBootSudo(t)
	containerNICIncus(t, c, `{"type":"nic","network":"incusbr0"}`,
		`*"network show incusbr0"*) echo "ipv4.address: 10.0.0.1/24" ;;`)
	seedNftContainer(t, c)

	b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, c, logger.NewDiscard())
	if err := b.Check(); err != nil {
		t.Fatal(err)
	}
	if err := b.Apply(context.Background()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if recs := readPolicyRecords(t, home, c); len(recs) != 0 {
		t.Errorf("the build must write no policy audit record, got %d", len(recs))
	}
	b.Teardown()
}

// fakeRuleListSudo is a sudo/nft fake whose `ip coi forward` listing holds one
// rule of the container's policy (comment "coi-<ip>", handle 77) and one of its
// boot block (comment "coi-boot-<name>", handle 88), and that records the nft
// batches it is given. Teardown removes rules by handle, so the batch is what
// shows which of the two it actually deleted.
func fakeRuleListSudo(t *testing.T, container string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> \"" + logPath + "\"\nshift 2\ncase \"$*\" in\n" +
		`"-a list chain ip coi forward"*) echo 'chain ip coi forward {'; echo '	ip saddr 10.0.0.2 counter packets 0 bytes 0 accept comment "coi-10.0.0.2" # handle 77'; echo '	oifname "vethX" ip saddr 10.0.0.2 counter packets 0 bytes 0 drop comment "coi-boot-` + container + `" # handle 88'; echo '}' ;;` + "\n" +
		`"-a list chain ip6 coi forward"*) echo 'chain ip6 coi forward {'; echo '}' ;;` + "\n" +
		`"list table netdev coi"*) echo 'table ip6 coi {'; echo '}' ;;` + "\n" +
		`"list table bridge coi"*) echo 'table bridge coi {'; echo '}' ;;` + "\n" +
		`"-f -") s=$(cat); echo "$s" >> "` + logPath + `" ;;` + "\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := SudoEnabled()
	SetSudoAllowed(true)
	t.Cleanup(func() { SetSudoAllowed(prev) })
	return logPath
}

// teardownDeletes reports the rule deletions Teardown asked nft for, as one
// string of the batch lines written after the marker.
func teardownDeletes(t *testing.T, logPath string, marker int) string {
	t.Helper()
	var lines []string
	for _, l := range sudoCalls(t, logPath)[marker:] {
		if strings.HasPrefix(l, "delete ") {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

// Teardown must remove the forward rules keyed on the container's IP, not only
// the boot block: a leaked coi-<IP> rule outlives the build and then names
// whatever address the next container gets.
func TestBuildNetwork_RestrictedTeardownRemovesIPRules(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "bn-td-rules"
	sudoLog := fakeRuleListSudo(t, c)
	containerNICIncus(t, c, `{"type":"nic","network":"incusbr0"}`,
		`*"network show incusbr0"*) echo "ipv4.address: 10.0.0.1/24" ;;`)
	seedNftContainer(t, c)

	b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, c, logger.NewDiscard())
	if err := b.Check(); err != nil {
		t.Fatal(err)
	}
	if err := b.BlockBoot(); err != nil {
		t.Fatalf("BlockBoot: %v", err)
	}
	if err := b.Apply(context.Background()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	marker := len(sudoCalls(t, sudoLog))
	b.Teardown()

	got := teardownDeletes(t, sudoLog, marker)
	if !strings.Contains(got, "handle 77") {
		t.Errorf("the rule commented coi-10.0.0.2 must be deleted, batch:\n%s", got)
	}
	if !strings.Contains(got, "handle 88") {
		t.Errorf("the boot block must be deleted too, batch:\n%s", got)
	}
}

// The same for open mode: its teardown goes through the Manager, and skipping
// it leaves the open-mode accept rule behind.
func TestBuildNetwork_OpenTeardownRemovesIPRules(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Skip("no /sys/class/net/lo")
	}
	const c = "bn-td-open"
	sudoLog := fakeRuleListSudo(t, c)
	containerNICIncus(t, c, `{"type":"nic","network":"incusbr0"}`,
		`*"network show incusbr0"*) echo "ipv4.address: 10.0.0.1/24" ;;`)
	seedNftContainer(t, c)

	b := NewBuildNetwork(&config.NetworkConfig{Mode: config.NetworkModeOpen}, c, logger.NewDiscard())
	if err := b.Check(); err != nil {
		t.Fatal(err)
	}
	if err := b.BlockBoot(); err != nil {
		t.Fatalf("BlockBoot: %v", err)
	}
	if err := b.Apply(context.Background()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	marker := len(sudoCalls(t, sudoLog))
	b.Teardown()

	got := teardownDeletes(t, sudoLog, marker)
	if !strings.Contains(got, "handle 77") {
		t.Errorf("the open-mode rule commented coi-10.0.0.2 must be deleted, batch:\n%s", got)
	}
}
