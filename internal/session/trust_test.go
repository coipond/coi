package session

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tm(host, container string, ro, untrusted bool, src string) MountEntry {
	return MountEntry{
		HostPath:      host,
		ContainerPath: container,
		Readonly:      ro,
		Untrusted:     untrusted,
		SourcePath:    src,
	}
}

func ts(host, container, env string, untrusted bool, src string) SocketEntry {
	return SocketEntry{
		HostPath:      host,
		ContainerPath: container,
		EnvVar:        env,
		Untrusted:     untrusted,
		SourcePath:    src,
	}
}

func tc(host, container, mode string, untrusted bool, src string) CredentialEntry {
	return CredentialEntry{
		HostPath:      host,
		ContainerPath: container,
		Mode:          mode,
		Untrusted:     untrusted,
		SourcePath:    src,
	}
}

// filterMounts is a thin shim over FilterTrusted for the mounts-only tests.
func filterMounts(mc *MountConfig, ws string) (*MountConfig, []MountEntry) {
	keptMC, dropped, _, _, _, _, _, _ := FilterTrusted(mc, nil, nil, nil, ws)
	return keptMC, dropped
}

// filterCreds is a thin shim over FilterTrusted for the credentials-only tests.
func filterCreds(cc *CredentialConfig, ws string) (*CredentialConfig, []CredentialEntry) {
	_, _, _, _, keptCC, dropped, _, _ := FilterTrusted(nil, nil, cc, nil, ws)
	return keptCC, dropped
}

func TestSourceFingerprint_OrderIndependentAndSensitive(t *testing.T) {
	a := []MountEntry{tm("/h1", "/c1", false, true, "s"), tm("/h2", "/c2", true, true, "s")}
	b := []MountEntry{tm("/h2", "/c2", true, true, "s"), tm("/h1", "/c1", false, true, "s")}
	if sourceFingerprint(a, nil, nil, nil, 0) != sourceFingerprint(b, nil, nil, nil, 0) {
		t.Error("fingerprint should be order-independent")
	}
	roChanged := []MountEntry{tm("/h1", "/c1", true, true, "s"), tm("/h2", "/c2", true, true, "s")}
	if sourceFingerprint(a, nil, nil, nil, 0) == sourceFingerprint(roChanged, nil, nil, nil, 0) {
		t.Error("fingerprint should change when a readonly flag changes")
	}
	removed := []MountEntry{tm("/h1", "/c1", false, true, "s")}
	if sourceFingerprint(a, nil, nil, nil, 0) == sourceFingerprint(removed, nil, nil, nil, 0) {
		t.Error("fingerprint should change when a mount is removed")
	}
}

// A mount's shift override changes its effective writability, so flipping it
// must re-arm the trust prompt just like readonly (#604). All three states
// (unset / true / false) must fingerprint distinctly.
func TestSourceFingerprint_CoversShift(t *testing.T) {
	withShift := func(s *bool) []MountEntry {
		m := tm("/h1", "/c1", false, true, "s")
		m.Shift = s
		return []MountEntry{m}
	}
	tt, ff := true, false
	unset := sourceFingerprint(withShift(nil), nil, nil, nil, 0)
	on := sourceFingerprint(withShift(&tt), nil, nil, nil, 0)
	off := sourceFingerprint(withShift(&ff), nil, nil, nil, 0)

	if unset == on {
		t.Error("fingerprint should change when shift goes from unset to true")
	}
	if unset == off {
		t.Error("fingerprint should change when shift goes from unset to false")
	}
	if on == off {
		t.Error("fingerprint should differ between shift=true and shift=false")
	}
}

func TestSourceFingerprint_CoversSockets(t *testing.T) {
	mounts := []MountEntry{tm("/h1", "/c1", false, true, "s")}
	sockA := []SocketEntry{ts("/run/a.sock", "/c/a.sock", "A_SOCK", true, "s")}
	sockB := []SocketEntry{ts("/run/b.sock", "/c/a.sock", "A_SOCK", true, "s")}
	if sourceFingerprint(mounts, nil, nil, nil, 0) == sourceFingerprint(mounts, sockA, nil, nil, 0) {
		t.Error("adding a socket should change the fingerprint")
	}
	if sourceFingerprint(mounts, sockA, nil, nil, 0) == sourceFingerprint(mounts, sockB, nil, nil, 0) {
		t.Error("changing a socket host path should change the fingerprint")
	}
	sockTwoA := []SocketEntry{
		ts("/run/a.sock", "/c/a.sock", "A", true, "s"),
		ts("/run/b.sock", "/c/b.sock", "B", true, "s"),
	}
	sockTwoB := []SocketEntry{
		ts("/run/b.sock", "/c/b.sock", "B", true, "s"),
		ts("/run/a.sock", "/c/a.sock", "A", true, "s"),
	}
	if sourceFingerprint(mounts, sockTwoA, nil, nil, 0) != sourceFingerprint(mounts, sockTwoB, nil, nil, 0) {
		t.Error("fingerprint should be order-independent across sockets")
	}
}

func TestSourceFingerprint_CoversCredentials(t *testing.T) {
	mounts := []MountEntry{tm("/h1", "/c1", false, true, "s")}
	credA := []CredentialEntry{tc("/home/u/.ollama/id_ed25519", ".ollama/id_ed25519", "0600", true, "s")}
	credB := []CredentialEntry{tc("/home/u/.ollama/id_ed25519", ".ollama/id_ed25519", "0644", true, "s")}
	if sourceFingerprint(mounts, nil, nil, nil, 0) == sourceFingerprint(mounts, nil, credA, nil, 0) {
		t.Error("adding a credential entry should change the fingerprint")
	}
	if sourceFingerprint(mounts, nil, credA, nil, 0) == sourceFingerprint(mounts, nil, credB, nil, 0) {
		t.Error("changing a credential entry's mode should change the fingerprint")
	}
}

// The ad-hoc credential fingerprint line is byte-identical to before bundles
// were gated, so an approval of a source that declares no bundle stays valid.
func TestSourceFingerprint_AdHocCredentialFormatIsStable(t *testing.T) {
	const line = `credential:"/h"|"/c"|"0600"`
	want := sha256.Sum256([]byte(line))
	got := sourceFingerprint(nil, nil, []CredentialEntry{tc("/h", "/c", "0600", true, "s")}, nil, 0)
	if got != hex.EncodeToString(want[:]) {
		t.Errorf("ad-hoc credential fingerprint = %s, want sha256 of %q", got, line)
	}
}

// A bundle fingerprint line carries the bundle name, so renaming a bundle or
// adding a file to it re-arms approval even when the expanded files would
// match, and it can never collide with an ad-hoc line for the same paths.
func TestSourceFingerprint_BundleCredentialFormatIsStable(t *testing.T) {
	const line = `credential-bundle:"codex"|"/h"|"/c"|"0600"`
	want := sha256.Sum256([]byte(line))
	bundle := func(name, host, container string) CredentialEntry {
		return CredentialEntry{BundleName: name, HostPath: host, ContainerPath: container, Mode: "0600", Untrusted: true, SourcePath: "s"}
	}
	if got := sourceFingerprint(nil, nil, []CredentialEntry{bundle("codex", "/h", "/c")}, nil, 0); got != hex.EncodeToString(want[:]) {
		t.Errorf("bundle credential fingerprint = %s, want sha256 of %q", got, line)
	}
	if sourceFingerprint(nil, nil, []CredentialEntry{bundle("codex", "/h", "/c")}, nil, 0) ==
		sourceFingerprint(nil, nil, []CredentialEntry{bundle("codex2", "/h", "/c")}, nil, 0) {
		t.Error("renaming a bundle should change the fingerprint")
	}
	one := []CredentialEntry{bundle("codex", "/h", "/c")}
	two := append(append([]CredentialEntry{}, one...), bundle("codex", "/h2", "/c2"))
	if sourceFingerprint(nil, nil, one, nil, 0) == sourceFingerprint(nil, nil, two, nil, 0) {
		t.Error("adding a file to a bundle should change the fingerprint")
	}
	if sourceFingerprint(nil, nil, one, nil, 0) == sourceFingerprint(nil, nil, []CredentialEntry{tc("/h", "/c", "0600", true, "s")}, nil, 0) {
		t.Error("a bundle entry must not hash the same as an ad-hoc entry with the same paths")
	}
}

func TestFilterTrusted_GatesOnlyEscapingUntrusted(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	outside := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")

	mc := &MountConfig{Mounts: []MountEntry{
		tm(filepath.Join(ws, "sub"), "/c-in", false, true, src),
		tm(outside, "/c-out", false, true, src),
		tm(outside, "/c-trusted-scope", false, false, ""),
	}}

	kept, dropped := filterMounts(mc, ws)
	if len(dropped) != 1 || dropped[0].ContainerPath != "/c-out" {
		t.Fatalf("expected only the escaping untrusted mount dropped, got %+v", dropped)
	}
	if len(kept.Mounts) != 2 {
		t.Fatalf("expected 2 kept mounts, got %d", len(kept.Mounts))
	}
}

func TestFilterTrusted_GatesUntrustedSockets(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")

	sc := &SocketConfig{Sockets: []SocketEntry{
		ts("/run/host.sock", "/c/host.sock", "BROKER", true, src),
		ts("/run/trusted.sock", "/c/t.sock", "T", false, ""),
	}}

	_, _, keptSC, dropped, _, _, _, _ := FilterTrusted(nil, sc, nil, nil, ws)
	if len(dropped) != 1 || dropped[0].EnvVar != "BROKER" {
		t.Fatalf("expected the untrusted socket dropped, got %+v", dropped)
	}
	if len(keptSC.Sockets) != 1 || keptSC.Sockets[0].EnvVar != "T" {
		t.Fatalf("expected only the trusted-scope socket kept, got %+v", keptSC.Sockets)
	}
}

func TestFilterTrusted_GatesUntrustedAdHocCredentials(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")

	cc := &CredentialConfig{Entries: []CredentialEntry{
		tc("/home/u/.aws/credentials", "/home/code/.aws/credentials", "0600", true, src),
		tc("/home/u/.gh/token", "/home/code/.gh/token", "", false, ""),
	}}

	kept, dropped := filterCreds(cc, ws)
	if len(dropped) != 1 || dropped[0].ContainerPath != "/home/code/.aws/credentials" {
		t.Fatalf("expected the untrusted ad-hoc credential dropped, got %+v", dropped)
	}
	if len(kept.Entries) != 1 || kept.Entries[0].ContainerPath != "/home/code/.gh/token" {
		t.Fatalf("expected only the trusted-scope credential kept, got %+v", kept.Entries)
	}
}

func TestFilterTrusted_GatesUntrustedBundleCredentials(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")

	// A two-file bundle from an untrusted project config is gated in full;
	// the same bundle from a trusted source is kept.
	cc := &CredentialConfig{Entries: []CredentialEntry{
		{HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", BundleName: "codex", Untrusted: true, SourcePath: src},
		{HostPath: "/home/u/.codex/config.toml", ContainerPath: ".codex/config.toml", BundleName: "codex", Untrusted: true, SourcePath: src},
		{HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", BundleName: "codex"},
	}}

	kept, dropped := filterCreds(cc, ws)
	if len(dropped) != 2 {
		t.Fatalf("both untrusted bundle files should be dropped, got dropped=%+v", dropped)
	}
	if len(kept.Entries) != 1 || kept.Entries[0].Untrusted {
		t.Fatalf("expected only the trusted-scope bundle entry kept, got %+v", kept.Entries)
	}
}

func TestFilterTrusted_GatesUntrustedPorts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")

	pc := &PortConfig{
		Pool:           3,
		PoolUntrusted:  true,
		PoolSourcePath: src,
		Ports: []PortEntry{
			{Name: "pg", ContainerPort: 5432, HostPort: 5432, Untrusted: true, SourcePath: src},
			{Name: "web", ContainerPort: 3000},
		},
	}

	_, _, _, _, _, _, keptPC, dropped := FilterTrusted(nil, nil, nil, pc, ws)
	if len(dropped) != 2 { // the pg entry plus the synthetic pool entry
		t.Fatalf("expected untrusted entry + pool dropped, got %+v", dropped)
	}
	if keptPC.Pool != 0 {
		t.Errorf("untrusted pool with no trusted fallback must drop to 0, got %d", keptPC.Pool)
	}
	if len(keptPC.Ports) != 1 || keptPC.Ports[0].Name != "web" {
		t.Errorf("expected only the trusted-scope entry kept, got %+v", keptPC.Ports)
	}
}

func TestFilterTrusted_UntrustedPoolRestoresTrustedFallback(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")

	// An untrusted repo pool=5 overwrote the user's own trusted pool=3 at
	// merge time; dropping the overlay must restore 3, not disable the pool.
	pc := &PortConfig{Pool: 5, PoolUntrusted: true, PoolSourcePath: src, PoolTrustedFallback: 3}

	_, _, _, _, _, _, keptPC, dropped := FilterTrusted(nil, nil, nil, pc, ws)
	if keptPC.Pool != 3 {
		t.Errorf("dropped untrusted pool must restore the trusted fallback, got %d", keptPC.Pool)
	}
	if keptPC.PoolUntrusted {
		t.Error("restored pool must not stay flagged untrusted")
	}
	if len(dropped) != 1 || dropped[0].Name != "pool of 5 ports" {
		t.Errorf("dropped pool must be reported readably, got %+v", dropped)
	}
	if DescribeDroppedPort(dropped[0]) != "port pool of 5 ports" {
		t.Errorf("DescribeDroppedPort rendering: %q", DescribeDroppedPort(dropped[0]))
	}
}

func TestFilterTrusted_TrustAllEnvBypasses(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "1")
	ws := t.TempDir()
	outside := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	mc := &MountConfig{Mounts: []MountEntry{
		tm(outside, "/c", false, true, src),
	}}
	sc := &SocketConfig{Sockets: []SocketEntry{
		ts("/run/host.sock", "/c/host.sock", "BROKER", true, src),
	}}
	cc := &CredentialConfig{Entries: []CredentialEntry{
		tc("/home/u/.aws/credentials", "/home/code/.aws/credentials", "0600", true, src),
		{HostPath: "/home/u/.ollama/id_ed25519", ContainerPath: ".ollama/id_ed25519", BundleName: "ollama", Untrusted: true, SourcePath: src},
	}}
	_, droppedM, _, droppedS, _, droppedC, _, _ := FilterTrusted(mc, sc, cc, nil, ws)
	if len(droppedM) != 0 || len(droppedS) != 0 || len(droppedC) != 0 {
		t.Fatalf("COI_TRUST_ALL=1 should bypass gating, got droppedM=%+v droppedS=%+v droppedC=%+v", droppedM, droppedS, droppedC)
	}
}

func TestTrustThenRevokeOnMountChange(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	outside := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	mc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, src)}}

	if _, dropped := filterMounts(mc, ws); len(dropped) != 1 {
		t.Fatal("escaping untrusted mount should be gated before trust")
	}

	sources, err := TrustSources(mc, nil, nil, nil, ws)
	if err != nil || len(sources) != 1 || sources[0] != src {
		t.Fatalf("TrustSources: sources=%v err=%v", sources, err)
	}

	if _, dropped := filterMounts(mc, ws); len(dropped) != 0 {
		t.Fatal("mount should be allowed after trust")
	}

	changed := &MountConfig{Mounts: []MountEntry{
		tm(outside, "/c", false, true, src),
		tm(outside, "/c2", false, true, src),
	}}
	if _, dropped := filterMounts(changed, ws); len(dropped) != 2 {
		t.Fatalf("changed mount set should re-arm gating, got dropped=%d", len(dropped))
	}
}

// A bundle approval covers the bundle name: renaming it or adding a second
// bundle re-arms the whole source, even when the expanded files match.
func TestTrust_BundleApprovalCoversTheBundleName(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")

	bundle := func(name string) *CredentialConfig {
		return &CredentialConfig{Entries: []CredentialEntry{
			{HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", Mode: "0600", BundleName: name, Untrusted: true, SourcePath: src},
		}}
	}
	cc := bundle("codex")
	if _, dropped := filterCreds(cc, ws); len(dropped) != 1 {
		t.Fatal("untrusted bundle should be gated before trust")
	}
	sources, err := TrustSources(nil, nil, cc, nil, ws)
	if err != nil || len(sources) != 1 || sources[0] != src {
		t.Fatalf("TrustSources: sources=%v err=%v", sources, err)
	}
	if _, dropped := filterCreds(cc, ws); len(dropped) != 0 {
		t.Fatal("bundle should be allowed after trust")
	}
	if _, dropped := filterCreds(bundle("other"), ws); len(dropped) != 1 {
		t.Fatalf("renaming the bundle should re-arm gating, got dropped=%d", len(dropped))
	}
	two := &CredentialConfig{Entries: []CredentialEntry{
		{HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", Mode: "0600", BundleName: "codex", Untrusted: true, SourcePath: src},
		{HostPath: "/home/u/.ollama/id_ed25519", ContainerPath: ".ollama/id_ed25519", Mode: "0600", BundleName: "ollama", Untrusted: true, SourcePath: src},
	}}
	if _, dropped := filterCreds(two, ws); len(dropped) != 2 {
		t.Fatalf("adding a second bundle should re-arm gating for the source, got dropped=%d", len(dropped))
	}
}

func TestTrust_CombinedMountSocketAndCredentialSource(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	outside := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	mc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, src)}}
	sc := &SocketConfig{Sockets: []SocketEntry{ts("/run/host.sock", "/c/host.sock", "BROKER", true, src)}}
	cc := &CredentialConfig{Entries: []CredentialEntry{tc("/home/u/.aws/credentials", "/home/code/.aws/credentials", "0600", true, src)}}

	_, dM, _, dS, _, dC, _, _ := FilterTrusted(mc, sc, cc, nil, ws)
	if len(dM) != 1 || len(dS) != 1 || len(dC) != 1 {
		t.Fatalf("all three should be gated before trust, dM=%d dS=%d dC=%d", len(dM), len(dS), len(dC))
	}

	sources, err := TrustSources(mc, sc, cc, nil, ws)
	if err != nil || len(sources) != 1 {
		t.Fatalf("TrustSources: sources=%v err=%v", sources, err)
	}
	_, dM, _, dS, _, dC, _, _ = FilterTrusted(mc, sc, cc, nil, ws)
	if len(dM) != 0 || len(dS) != 0 || len(dC) != 0 {
		t.Fatalf("all three should be trusted after approval, dM=%d dS=%d dC=%d", len(dM), len(dS), len(dC))
	}

	// Changing the credential entry alone re-arms the combined fingerprint.
	ccChanged := &CredentialConfig{Entries: []CredentialEntry{tc("/home/u/.aws/credentials", "/home/code/.aws/credentials", "0644", true, src)}}
	_, dM, _, dS, _, dC, _, _ = FilterTrusted(mc, sc, ccChanged, nil, ws)
	if len(dM) != 1 || len(dS) != 1 || len(dC) != 1 {
		t.Fatalf("changing the credential entry should re-arm gating for the whole source, dM=%d dS=%d dC=%d", len(dM), len(dS), len(dC))
	}
}

func TestUntrustSources(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	outside := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	mc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, src)}}

	if _, err := TrustSources(mc, nil, nil, nil, ws); err != nil {
		t.Fatal(err)
	}
	if _, dropped := filterMounts(mc, ws); len(dropped) != 0 {
		t.Fatal("should be trusted")
	}

	n, err := UntrustSources([]string{src})
	if err != nil || n != 1 {
		t.Fatalf("UntrustSources n=%d err=%v", n, err)
	}
	if _, dropped := filterMounts(mc, ws); len(dropped) != 1 {
		t.Fatal("should be gated again after untrust")
	}
}

// An approval recorded under one spelling of the config file must be revoked
// when untrust names the file through another spelling.
func TestUntrustSources_RevokesOtherSpellings(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(ws, ".coi", "config.toml")
	if err := os.WriteFile(src, []byte("[container]\nimage = \"x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	mc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, src)}}
	if _, err := TrustSources(mc, nil, nil, nil, ws); err != nil {
		t.Fatal(err)
	}
	linkSrc := filepath.Join(link, ".coi", "config.toml")
	n, err := UntrustSources([]string{linkSrc})
	if err != nil || n != 1 {
		t.Fatalf("UntrustSources = %d, %v; want 1", n, err)
	}
	if _, dropped := filterMounts(mc, ws); len(dropped) != 1 {
		t.Fatal("the approval survived untrust through the symlinked spelling")
	}
}

// A store written by an older coi can hold the same approval under two
// spellings; untrust revokes every one of them and reports each entry it
// removed.
func TestUntrustSources_CountsEverySpelling(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	proj := t.TempDir()
	src := filepath.Join(proj, ".coi", "config.toml")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(proj, link); err != nil {
		t.Fatal(err)
	}
	linkSrc := filepath.Join(link, ".coi", "config.toml")
	if err := writeTrustStore(trustStore{Approvals: map[string]string{src: "fp", linkSrc: "fp"}}); err != nil {
		t.Fatal(err)
	}
	n, err := UntrustSources([]string{src})
	if err != nil || n != 2 {
		t.Fatalf("UntrustSources = %d, %v; want 2", n, err)
	}
	store, err := loadTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(store) != 0 {
		t.Fatalf("spellings left in the store: %v", store)
	}
}

// A repo that symlinks its .coi dir into an approved project is a different
// project: it must not inherit that project's approval, even though the two
// config paths resolve to one file.
func TestFilterTrusted_SymlinkedCoiDirDoesNotInheritApproval(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	proj := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proj, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(proj, ".coi", "config.toml")
	outside := t.TempDir()
	mc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, src)}}
	if _, err := TrustSources(mc, nil, nil, nil, proj); err != nil {
		t.Fatal(err)
	}

	evil := t.TempDir()
	if err := os.Symlink(filepath.Join(proj, ".coi"), filepath.Join(evil, ".coi")); err != nil {
		t.Fatal(err)
	}
	evilMc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, filepath.Join(evil, ".coi", "config.toml"))}}
	if _, dropped := filterMounts(evilMc, evil); len(dropped) != 1 {
		t.Fatal("a symlinked .coi dir inherited the approval of the project it points into")
	}
}

// The same for a single config file symlinked out of the approved project.
func TestFilterTrusted_SymlinkedConfigFileDoesNotInheritApproval(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	proj := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proj, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(proj, ".coi", "config.toml")
	outside := t.TempDir()
	mc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, src)}}
	if _, err := TrustSources(mc, nil, nil, nil, proj); err != nil {
		t.Fatal(err)
	}

	evil := t.TempDir()
	if err := os.MkdirAll(filepath.Join(evil, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, filepath.Join(evil, ".coi", "config.toml")); err != nil {
		t.Fatal(err)
	}
	evilMc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, filepath.Join(evil, ".coi", "config.toml"))}}
	if _, dropped := filterMounts(evilMc, evil); len(dropped) != 1 {
		t.Fatal("a symlinked config file inherited the approval of the project it points into")
	}
}

// A profile dir named .coi, reached through a profiles dir symlinked into an
// approved project, does not inherit that project's approval either: a
// profile belongs to the project that owns the .coi dir it is under.
func TestFilterTrusted_ProfileNamedCoiDoesNotInheritApproval(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	proj := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proj, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(proj, ".coi", "config.toml")
	outside := t.TempDir()
	mc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, src)}}
	if _, err := TrustSources(mc, nil, nil, nil, proj); err != nil {
		t.Fatal(err)
	}

	evil := t.TempDir()
	if err := os.MkdirAll(filepath.Join(evil, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(proj, filepath.Join(evil, ".coi", "profiles")); err != nil {
		t.Fatal(err)
	}
	profSrc := filepath.Join(evil, ".coi", "profiles", ".coi", "config.toml")
	evilMc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, profSrc)}}
	if _, dropped := filterMounts(evilMc, evil); len(dropped) != 1 {
		t.Fatal("a profile named .coi inherited the approval of the project its path resolves into")
	}
}

// A workspace nested below a profiles dir is its own project: an approval
// recorded in its real dir counts when it loads through a symlinked
// spelling of itself.
func TestTrustSources_WorkspaceUnderProfilesDirKeepsApprovalUnderSpellings(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	host := t.TempDir()
	proj := filepath.Join(host, ".coi", "profiles", "foo")
	if err := os.MkdirAll(filepath.Join(proj, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(proj, ".coi", "config.toml")
	outside := t.TempDir()
	mc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, src)}}
	if _, err := TrustSources(mc, nil, nil, nil, proj); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(proj, link); err != nil {
		t.Fatal(err)
	}
	linkMc := &MountConfig{Mounts: []MountEntry{tm(outside, "/c", false, true, filepath.Join(link, ".coi", "config.toml"))}}
	if _, dropped := filterMounts(linkMc, link); len(dropped) != 0 {
		t.Fatal("the approval did not carry to the symlinked spelling of a workspace under a profiles dir")
	}
}

// A project config and one of its profiles are different sources: approving
// both keeps both entries, and untrust of one leaves the other.
func TestTrustSources_ProfileAndProjectConfigAreSeparateSources(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	proj := t.TempDir()
	src := filepath.Join(proj, ".coi", "config.toml")
	profSrc := filepath.Join(proj, ".coi", "profiles", "dev", "config.toml")
	outside1, outside2 := t.TempDir(), t.TempDir()
	mc := &MountConfig{Mounts: []MountEntry{
		tm(outside1, "/c1", false, true, src),
		tm(outside2, "/c2", false, true, profSrc),
	}}
	if _, err := TrustSources(mc, nil, nil, nil, proj); err != nil {
		t.Fatal(err)
	}
	store, err := loadTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(store) != 2 {
		t.Fatalf("approving the profile dropped the project config's approval: %v", store)
	}
	if n, err := UntrustSources([]string{src}); err != nil || n != 1 {
		t.Fatalf("UntrustSources = %d, %v; want 1", n, err)
	}
	if store, err = loadTrustStore(); err != nil {
		t.Fatal(err)
	}
	if len(store) != 1 || store[profSrc] == "" {
		t.Fatalf("untrust of the project config took the profile's approval: %v", store)
	}
}

// Re-approving under another spelling replaces the approval stored under the
// first one: a stale fingerprint under one spelling must not outlive a newer
// approval under another.
func TestTrustSources_ReApprovalReplacesOtherSpellings(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	proj := t.TempDir()
	src := filepath.Join(proj, ".coi", "config.toml")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(proj, link); err != nil {
		t.Fatal(err)
	}
	linkSrc := filepath.Join(link, ".coi", "config.toml")
	outside := t.TempDir()

	v1 := &MountConfig{Mounts: []MountEntry{tm(outside, "/c1", false, true, src)}}
	if _, err := TrustSources(v1, nil, nil, nil, proj); err != nil {
		t.Fatal(err)
	}
	// The config changes (v2) and is re-approved through the symlinked spelling.
	v2 := &MountConfig{Mounts: []MountEntry{tm(outside, "/c2", false, true, linkSrc)}}
	if _, err := TrustSources(v2, nil, nil, nil, proj); err != nil {
		t.Fatal(err)
	}
	store, err := loadTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(store) != 1 {
		t.Fatalf("the stale approval survived re-approval: %v", store)
	}
	// The file goes back to v1: neither spelling may apply the superseded v1.
	if _, dropped := filterMounts(v1, proj); len(dropped) != 1 {
		t.Error("the superseded v1 approval applied under the real spelling")
	}
	v1Link := &MountConfig{Mounts: []MountEntry{tm(outside, "/c1", false, true, linkSrc)}}
	if _, dropped := filterMounts(v1Link, proj); len(dropped) != 1 {
		t.Error("the superseded v1 approval applied under the symlinked spelling")
	}
}

func TestSplitProjectConfig(t *testing.T) {
	tests := []struct {
		p, proj, sub string
		ok           bool
	}{
		{"/home/u/proj/.coi/config.toml", "/home/u/proj", "config.toml", true},
		{"/home/u/proj/.coi/configs/extra.toml", "/home/u/proj", "configs/extra.toml", true},
		{"/home/u/proj/.coi/profiles/dev/config.toml", "/home/u/proj", "profiles/dev/config.toml", true},
		{"/evil3/.coi/profiles/.coi/config.toml", "/evil3", "profiles/.coi/config.toml", true},
		{"/home/u/proj/.coi/profiles/foo/.coi/config.toml", "/home/u/proj/.coi/profiles/foo", "config.toml", true},
		{"/home/u/profiles/.coi/config.toml", "/home/u/profiles", "config.toml", true},
		{"/home/u/.coi/proj/.coi/config.toml", "/home/u/.coi/proj", "config.toml", true},
		{"/.coi/config.toml", "/", "config.toml", true},
		{"/home/u/proj/config.toml", "", "", false},
		{"/home/u/proj/.coi", "", "", false},
	}
	for _, tc := range tests {
		proj, sub, ok := splitProjectConfig(tc.p)
		if proj != tc.proj || sub != tc.sub || ok != tc.ok {
			t.Errorf("splitProjectConfig(%q) = %q, %q, %v; want %q, %q, %v",
				tc.p, proj, sub, ok, tc.proj, tc.sub, tc.ok)
		}
	}
}

func TestHostEscapesWorkspace_Symlinks(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()

	if err := os.Symlink(outside, filepath.Join(ws, "link")); err != nil {
		t.Fatal(err)
	}
	if !hostEscapesWorkspace(ws, filepath.Join(ws, "link")) {
		t.Error("in-workspace symlink to an outside dir must be detected as escaping")
	}
	if !hostEscapesWorkspace(ws, filepath.Join(ws, "link", "sub")) {
		t.Error("a path through an in-workspace symlink must be escaping")
	}

	if err := os.Symlink(filepath.Join(outside, "missing"), filepath.Join(ws, "dangling")); err != nil {
		t.Fatal(err)
	}
	if !hostEscapesWorkspace(ws, filepath.Join(ws, "dangling")) {
		t.Error("dangling symlink pointing outside must be escaping")
	}

	realDir := filepath.Join(ws, "realdir")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if hostEscapesWorkspace(ws, realDir) {
		t.Error("a real in-workspace dir must not be escaping")
	}
	if hostEscapesWorkspace(ws, filepath.Join(ws, "notyet")) {
		t.Error("a non-existent in-workspace path must not be escaping")
	}
}

func TestFilterTrusted_SymlinkEscapeGated(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(ws, "link")); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(ws, ".coi", "config.toml")
	mc := &MountConfig{Mounts: []MountEntry{tm(filepath.Join(ws, "link"), "/c", false, true, src)}}
	_, dropped := filterMounts(mc, ws)
	if len(dropped) != 1 {
		t.Fatalf("symlink-escaping untrusted mount must be gated, dropped=%d", len(dropped))
	}
}

func TestFilterTrusted_GatesReadonlyEscaping(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	outside := t.TempDir()
	mc := &MountConfig{Mounts: []MountEntry{
		tm(outside, "/c", true, true, filepath.Join(ws, ".coi", "config.toml")),
	}}
	if _, dropped := filterMounts(mc, ws); len(dropped) != 1 {
		t.Fatalf("read-only escaping untrusted mount must be gated, dropped=%d", len(dropped))
	}
}

func TestUntrustedSourcePaths(t *testing.T) {
	ws := t.TempDir()
	srcA := filepath.Join(ws, ".coi", "config.toml")
	srcB := filepath.Join(ws, ".coi", "profiles", "dev", "config.toml")
	mc := &MountConfig{Mounts: []MountEntry{
		tm("/x", "/cx", false, true, srcA),
		tm("/y", "/cy", false, true, srcA),
		tm("/w", "/cw", false, false, ""),
	}}
	sc := &SocketConfig{Sockets: []SocketEntry{
		ts("/z", "/cz", "Z", true, srcB),
		ts("/t", "/ct", "T", false, ""),
	}}
	got := UntrustedSourcePaths(mc, sc, nil, nil)
	want := []string{srcA, srcB}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("UntrustedSourcePaths = %v, want sorted distinct %v", got, want)
	}
}

func TestUntrustedSourcePaths_IncludesBundleCredentials(t *testing.T) {
	ws := t.TempDir()
	srcA := filepath.Join(ws, ".coi", "config.toml")
	srcB := filepath.Join(ws, ".coi", "profiles", "dev", "config.toml")
	cc := &CredentialConfig{Entries: []CredentialEntry{
		tc("/x", "/cx", "", true, srcA),
		{HostPath: "/y", ContainerPath: "/cy", BundleName: "ollama", Untrusted: true, SourcePath: srcB},
	}}
	got := UntrustedSourcePaths(nil, nil, cc, nil)
	want := []string{srcA, srcB}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("UntrustedSourcePaths = %v, want sorted distinct %v", got, want)
	}
}

func TestFilterTrusted_NoEscapingIsNoop(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	mc := &MountConfig{Mounts: []MountEntry{
		tm(filepath.Join(ws, "a"), "/a", false, true, filepath.Join(ws, ".coi", "config.toml")),
		tm("/anywhere", "/b", false, false, ""),
	}}
	kept, dropped := filterMounts(mc, ws)
	if len(dropped) != 0 || len(kept.Mounts) != 2 {
		t.Fatalf("no escaping untrusted mounts should mean no gating; dropped=%d kept=%d",
			len(dropped), len(kept.Mounts))
	}
}

// GateTrusted keeps trusted entries, drops each untrusted kind with its own
// warning, and on a reused container warns once that dropped mounts stay
// attached.
func TestGateTrusted_WarnsPerDroppedEntry(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	f := func() TrustedForwarding {
		return TrustedForwarding{
			Mounts: &MountConfig{Mounts: []MountEntry{
				{HostPath: "/etc", ContainerPath: "/mnt/etc", Untrusted: true, SourcePath: src},
				{HostPath: "/srv", ContainerPath: "/mnt/srv"},
			}},
			Sockets:     &SocketConfig{Sockets: []SocketEntry{{HostPath: "/run/x.sock", ContainerPath: "/x.sock", Untrusted: true, SourcePath: src}}},
			Credentials: &CredentialConfig{Entries: []CredentialEntry{{HostPath: "/etc/cred", ContainerPath: "/cred", Untrusted: true, SourcePath: src}}},
			Ports:       &PortConfig{Ports: []PortEntry{{Name: "web", ContainerPort: 80, Untrusted: true, SourcePath: src}}},
		}
	}
	var logged []string
	logFn := func(msg string) { logged = append(logged, msg) }

	gated := GateTrusted(f(), ws, "coi-gate-1", nil, nil, false, logFn)
	if len(gated.Mounts.Mounts) != 1 || gated.Mounts.Mounts[0].HostPath != "/srv" {
		t.Errorf("mounts = %+v, want only the trusted /srv", gated.Mounts.Mounts)
	}
	if len(gated.Sockets.Sockets) != 0 || len(gated.Credentials.Entries) != 0 || len(gated.Ports.Ports) != 0 {
		t.Errorf("untrusted entries kept: %+v", gated)
	}
	want := []string{
		"Warning: ignoring untrusted mount from " + src + ": /etc -> /mnt/etc (resolves outside the workspace; run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted socket from " + src + ": /run/x.sock -> /x.sock (run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted credential entry from " + src + ": /etc/cred -> /cred (run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted port \"web\" (container:80) from " + src + " (a repo declaring host listeners can squat localhost ports; run 'coi trust' or set COI_TRUST_ALL=1)",
	}
	if strings.Join(logged, "\n") != strings.Join(want, "\n") {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(logged, "\n"), strings.Join(want, "\n"))
	}

	logged = nil
	GateTrusted(f(), ws, "coi-gate-2", nil, nil, true, logFn)
	if len(logged) == 0 || logged[0] != "Warning: 1 untrusted mount(s) remain attached from when this container was created; recreate it (coi kill + relaunch) to apply mount-trust changes" {
		t.Errorf("attached: warnings = %q", logged)
	}
}

// A dropped bundle warns once per (source, bundle), not once per file: a second
// bundle in the same source and the same bundle from a second source each get
// their own warning.
func TestGateTrusted_WarnsOncePerDroppedBundle(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	srcA := filepath.Join(ws, ".coi", "config.toml")
	srcB := filepath.Join(ws, ".coi", "profiles", "dev", "config.toml")
	f := TrustedForwarding{Credentials: &CredentialConfig{Entries: []CredentialEntry{
		{HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", BundleName: "codex", Untrusted: true, SourcePath: srcA},
		{HostPath: "/home/u/.codex/config.toml", ContainerPath: ".codex/config.toml", BundleName: "codex", Untrusted: true, SourcePath: srcA},
		{HostPath: "/home/u/.pi/agent/auth.json", ContainerPath: ".pi/agent/auth.json", BundleName: "pi", Untrusted: true, SourcePath: srcA},
		{HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", BundleName: "codex", Untrusted: true, SourcePath: srcB},
	}}}
	var logged []string
	logFn := func(msg string) { logged = append(logged, msg) }

	gated := GateTrusted(f, ws, "coi-bundle-1", nil, nil, false, logFn)
	if len(gated.Credentials.Entries) != 0 {
		t.Errorf("untrusted bundle entries kept: %+v", gated.Credentials.Entries)
	}
	want := []string{
		"Warning: ignoring untrusted credential bundle \"codex\" from " + srcA + " (run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted credential bundle \"pi\" from " + srcA + " (run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted credential bundle \"codex\" from " + srcB + " (run 'coi trust' or set COI_TRUST_ALL=1)",
	}
	if strings.Join(logged, "\n") != strings.Join(want, "\n") {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(logged, "\n"), strings.Join(want, "\n"))
	}
}
