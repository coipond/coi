package session

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

const projSrc = "/ws/.coi/config.toml"

func netWith(user []string, pending ...config.PendingDomains) *config.NetworkConfig {
	return &config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: user, PendingDomains: pending}
}

func pd(source string, domains ...string) config.PendingDomains {
	return config.PendingDomains{Source: source, Domains: domains}
}

func TestDomainsFingerprint(t *testing.T) {
	base := DomainsFingerprint([]string{"a.example:443", "b.example"})
	if got := DomainsFingerprint([]string{"b.example", "a.example:443", "b.example"}); got != base {
		t.Error("reordering or a duplicate changed the fingerprint")
	}
	for name, changed := range map[string][]string{
		"added":   {"a.example:443", "b.example", "c.example"},
		"removed": {"a.example:443"},
		"changed": {"a.example:443", "b.example:80"},
	} {
		if DomainsFingerprint(changed) == base {
			t.Errorf("%s entry left the fingerprint unchanged", name)
		}
	}
	// %q quoting: two entries cannot collide with one holding a newline.
	if DomainsFingerprint([]string{"a", "b"}) == DomainsFingerprint([]string{"a\nb"}) {
		t.Error("an embedded separator collided")
	}
}

func TestGateAllowedDomains_NotApprovedAddsNothing(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	n := netWith([]string{"1.1.1.1:443"}, pd(projSrc, "9.9.9.9:443"))
	unapproved := GateAllowedDomains(n)
	if !slices.Equal(n.AllowedDomains, []string{"1.1.1.1:443"}) {
		t.Errorf("allowed_domains = %v, want the user's list alone", n.AllowedDomains)
	}
	if len(unapproved) != 1 || unapproved[0].Source != projSrc {
		t.Errorf("unapproved = %+v", unapproved)
	}
}

func TestGateAllowedDomains_ApprovedIsAddedNotReplacing(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	pending := pd(projSrc, "9.9.9.9:443", "1.1.1.1:443")
	if _, err := TrustDomains([]config.PendingDomains{pending}); err != nil {
		t.Fatal(err)
	}
	n := netWith([]string{"1.1.1.1:443"}, pending)
	if unapproved := GateAllowedDomains(n); len(unapproved) != 0 {
		t.Errorf("unapproved = %+v", unapproved)
	}
	if want := []string{"1.1.1.1:443", "9.9.9.9:443"}; !slices.Equal(n.AllowedDomains, want) {
		t.Errorf("allowed_domains = %v, want %v (union, no duplicate)", n.AllowedDomains, want)
	}
	// Idempotent.
	GateAllowedDomains(n)
	if len(n.AllowedDomains) != 2 {
		t.Errorf("a second gate changed the list: %v", n.AllowedDomains)
	}
}

func TestGateAllowedDomains_ChangedListNeedsApprovalAgainReorderDoesNot(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	if _, err := TrustDomains([]config.PendingDomains{pd(projSrc, "9.9.9.9:443", "8.8.8.8:443")}); err != nil {
		t.Fatal(err)
	}
	reordered := netWith(nil, pd(projSrc, "8.8.8.8:443", "9.9.9.9:443"))
	if u := GateAllowedDomains(reordered); len(u) != 0 || len(reordered.AllowedDomains) != 2 {
		t.Errorf("reordering re-armed the approval: unapproved=%+v list=%v", u, reordered.AllowedDomains)
	}
	for name, list := range map[string][]string{
		"added":   {"9.9.9.9:443", "8.8.8.8:443", "7.7.7.7:443"},
		"removed": {"9.9.9.9:443"},
		"changed": {"9.9.9.9:443", "8.8.8.8:80"},
	} {
		n := netWith([]string{"1.1.1.1:443"}, pd(projSrc, list...))
		if u := GateAllowedDomains(n); len(u) != 1 {
			t.Errorf("%s: unapproved = %+v, want the source", name, u)
		}
		if !slices.Equal(n.AllowedDomains, []string{"1.1.1.1:443"}) {
			t.Errorf("%s: list = %v, want the user's alone", name, n.AllowedDomains)
		}
	}
}

func TestGateAllowedDomains_TrustAllEnv(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "1")
	n := netWith([]string{"1.1.1.1:443"}, pd(projSrc, "9.9.9.9:443"))
	if u := GateAllowedDomains(n); len(u) != 0 {
		t.Errorf("unapproved = %+v", u)
	}
	if !slices.Equal(n.AllowedDomains, []string{"1.1.1.1:443", "9.9.9.9:443"}) {
		t.Errorf("list = %v", n.AllowedDomains)
	}
}

// An unreadable store approves nothing, as FilterTrusted treats it.
func TestGateAllowedDomains_UnreadableStoreApprovesNothing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(TrustEnvVar, "")
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".coi", "trust.toml"), []byte("not = [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := netWith([]string{"1.1.1.1:443"}, pd(projSrc, "9.9.9.9:443"))
	if u := GateAllowedDomains(n); len(u) != 1 || len(n.AllowedDomains) != 1 {
		t.Errorf("unapproved=%+v list=%v", u, n.AllowedDomains)
	}
}

// The mount/socket table is not touched by a domain approval and the other way
// round, and an approval made before the domain table existed still holds.
func TestTrustStore_TablesKeepEachOther(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	mount := tm("/outside/data", "/data", false, true, projSrc)

	// A store written before the domain table: a mounts-only file.
	fp := sourceFingerprint([]MountEntry{mount}, nil, nil, nil, 0)
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := "[approvals]\n\"" + projSrc + "\" = \"" + fp + "\"\n"
	if err := os.WriteFile(filepath.Join(home, ".coi", "trust.toml"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	kept, dropped := filterMounts(&MountConfig{Mounts: []MountEntry{mount}}, ws)
	if len(dropped) != 0 || len(kept.Mounts) != 1 {
		t.Fatalf("an approval from before no longer holds: dropped=%+v", dropped)
	}

	// Saving a domain approval keeps the mount approval.
	if _, err := TrustDomains([]config.PendingDomains{pd(projSrc, "9.9.9.9:443")}); err != nil {
		t.Fatal(err)
	}
	if _, dropped := filterMounts(&MountConfig{Mounts: []MountEntry{mount}}, ws); len(dropped) != 0 {
		t.Errorf("saving a domain approval dropped the mount approval: %+v", dropped)
	}
	// Saving a mount approval keeps the domain approval.
	other := tm("/outside/other", "/other", false, true, "/ws2/.coi/config.toml")
	if _, err := TrustSources(&MountConfig{Mounts: []MountEntry{other}}, nil, nil, nil, ws); err != nil {
		t.Fatal(err)
	}
	n := netWith(nil, pd(projSrc, "9.9.9.9:443"))
	if u := GateAllowedDomains(n); len(u) != 0 {
		t.Errorf("saving a mount approval dropped the domain approval: %+v", u)
	}
}

func TestUntrustSources_RevokesDomainsToo(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	if _, err := TrustDomains([]config.PendingDomains{pd(projSrc, "9.9.9.9:443")}); err != nil {
		t.Fatal(err)
	}
	if n, err := UntrustSources([]string{projSrc}); err != nil || n != 1 {
		t.Fatalf("UntrustSources = %d, %v; want 1", n, err)
	}
	n := netWith(nil, pd(projSrc, "9.9.9.9:443"))
	if u := GateAllowedDomains(n); len(u) != 1 {
		t.Errorf("the approval survived untrust: %+v", u)
	}
}

// An allowed_domains approval recorded under one spelling of the config file
// must be revoked when untrust names the file through another spelling.
func TestUntrustSources_RevokesDomainsUnderOtherSpellings(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	proj := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proj, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(proj, ".coi", "config.toml")
	if err := os.WriteFile(src, []byte("[container]\nimage = \"x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(proj, link); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustDomains([]config.PendingDomains{pd(src, "9.9.9.9:443")}); err != nil {
		t.Fatal(err)
	}
	linkSrc := filepath.Join(link, ".coi", "config.toml")
	if n, err := UntrustSources([]string{linkSrc}); err != nil || n != 1 {
		t.Fatalf("UntrustSources = %d, %v; want 1", n, err)
	}
	n := netWith(nil, pd(src, "9.9.9.9:443"))
	if u := GateAllowedDomains(n); len(u) != 1 {
		t.Errorf("the domain approval survived untrust through the symlinked spelling: %+v", u)
	}
}

// Re-approving under another spelling replaces the approval stored under the
// first one: a superseded list under one spelling must not outlive a newer
// approval under another.
func TestTrustDomains_ReApprovalReplacesOtherSpellings(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	proj := t.TempDir()
	src := filepath.Join(proj, ".coi", "config.toml")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(proj, link); err != nil {
		t.Fatal(err)
	}
	linkSrc := filepath.Join(link, ".coi", "config.toml")
	if _, err := TrustDomains([]config.PendingDomains{pd(src, "9.9.9.9:443")}); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustDomains([]config.PendingDomains{pd(linkSrc, "8.8.8.8:53")}); err != nil {
		t.Fatal(err)
	}
	d, err := ListTrustedDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 1 {
		t.Fatalf("the superseded approval survived re-approval: %v", d)
	}
	n := netWith(nil, pd(src, "9.9.9.9:443"))
	if u := GateAllowedDomains(n); len(u) != 1 {
		t.Errorf("the superseded domain list was approved under the real spelling: %+v", u)
	}
}

func TestCheckPendingDomains_RejectsWhatTheAllowlistRejects(t *testing.T) {
	for _, bad := range []string{"*.example.com", "not a host:99999", "2001:db8::1"} {
		if err := CheckPendingDomains([]config.PendingDomains{pd(projSrc, "9.9.9.9:443", bad)}); err == nil {
			t.Errorf("entry %q accepted", bad)
		}
	}
	if err := CheckPendingDomains([]config.PendingDomains{pd(projSrc, "9.9.9.9:443", "github.com")}); err != nil {
		t.Errorf("valid list rejected: %v", err)
	}
}

// A corrupt trust.toml approves nothing, and the warning and the audit reason
// name the read error instead of saying the list is merely not approved.
func TestGateAllowedDomains_UnreadableStoreIsNamed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(TrustEnvVar, "")
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(home, ".coi", "trust.toml")
	if err := os.WriteFile(storePath, []byte("not = [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := netWith([]string{"1.1.1.1:443"}, pd(projSrc, "9.9.9.9:443"))
	u := GateAllowedDomains(n)
	if len(u) != 1 || len(n.AllowedDomains) != 1 {
		t.Fatalf("unapproved=%+v list=%v, want nothing approved", u, n.AllowedDomains)
	}
	warning := DomainsWarning(u[0])
	reason := DomainsDecisions(u)[0].Reason
	for name, text := range map[string]string{"warning": warning, "audit reason": reason} {
		if !strings.Contains(text, storePath) || !strings.Contains(text, "cannot read") {
			t.Errorf("%s = %q, want it to name %s and the read error", name, text, storePath)
		}
	}
	// A second gate gives the same answer.
	if again := GateAllowedDomains(n); len(again) != 1 || len(n.AllowedDomains) != 1 {
		t.Errorf("second gate: unapproved=%+v list=%v", again, n.AllowedDomains)
	}
}

// A missing file is no error: the plain not-approved text.
func TestGateAllowedDomains_MissingStoreIsNotAnError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(TrustEnvVar, "")
	u := GateAllowedDomains(netWith(nil, pd(projSrc, "9.9.9.9:443")))
	if len(u) != 1 || strings.Contains(DomainsWarning(u[0]), "cannot read") {
		t.Errorf("unapproved=%+v warning=%q", u, DomainsWarning(u[0]))
	}
}

func TestDomainsDecisions_QuoteEntries(t *testing.T) {
	ds := DomainsDecisions([]UnapprovedDomains{{PendingDomains: pd(projSrc, "evil\x1b[31m.example")}})
	if len(ds) != 1 || strings.Contains(ds[0].Resource, "\x1b") || ds[0].Source != projSrc {
		t.Errorf("decisions = %+v", ds)
	}
}
