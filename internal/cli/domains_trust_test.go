package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

const userAllowlistToml = "[network]\nmode = \"allowlist\"\nallowed_domains = [\"1.1.1.1:443\"]\n"

// projectApp loads a user config and a project config (the cwd) as a launch
// does, in a temporary HOME, and returns the app and the project config path.
func projectApp(t *testing.T, user, project string) (*App, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Setenv(session.TrustEnvVar, "")
	work := t.TempDir()
	t.Chdir(work)
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".coi", "config.toml"), user)
	projectPath := filepath.Join(work, ".coi", "config.toml")
	write(projectPath, project)
	// Resolve the temp dir the way Load's Abs does.
	if resolved, err := filepath.EvalSymlinks(work); err == nil {
		projectPath = filepath.Join(resolved, ".coi", "config.toml")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	return &App{workspace: work, cfg: cfg}, projectPath
}

func rewriteProject(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func reload(t *testing.T, a *App) {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	a.cfg = cfg
	a.warnedDomains = nil
}

func TestTrust_ApprovesProjectDomainsAddedToTheUsersList(t *testing.T) {
	a, _ := projectApp(t, userAllowlistToml, "[network]\nallowed_domains = [\"9.9.9.9:443\"]\n")

	// Before approval: only the user's list, one warning naming the source.
	out := captureOutput(t, &os.Stderr, func() { a.gateNetworkDomains(a.cfg) })
	if !slices.Equal(a.cfg.Network.AllowedDomains, []string{"1.1.1.1:443"}) {
		t.Errorf("before: allowed_domains = %v", a.cfg.Network.AllowedDomains)
	}
	if !strings.Contains(out, "ignoring 1 allowed_domains entry") || !strings.Contains(out, "coi trust") {
		t.Errorf("warning = %q", out)
	}

	out = captureOutput(t, &os.Stderr, func() {
		if err := a.runTrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, `"9.9.9.9:443"`) || !strings.Contains(out, "Trusted allowed_domains from") {
		t.Errorf("trust output = %q", out)
	}

	reload(t, a)
	if warn := captureOutput(t, &os.Stderr, func() { a.gateNetworkDomains(a.cfg) }); warn != "" {
		t.Errorf("approved list warned: %q", warn)
	}
	if want := []string{"1.1.1.1:443", "9.9.9.9:443"}; !slices.Equal(a.cfg.Network.AllowedDomains, want) {
		t.Errorf("after: allowed_domains = %v, want %v", a.cfg.Network.AllowedDomains, want)
	}
}

func TestTrust_ChangedListIsBlockedAgainAndWarns(t *testing.T) {
	a, project := projectApp(t, userAllowlistToml, "[network]\nallowed_domains = [\"9.9.9.9:443\"]\n")
	captureOutput(t, &os.Stderr, func() {
		if err := a.runTrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	rewriteProject(t, project, "[network]\nallowed_domains = [\"9.9.9.9:443\", \"8.8.8.8:443\"]\n")
	reload(t, a)
	out := captureOutput(t, &os.Stderr, func() { a.gateNetworkDomains(a.cfg) })
	if !slices.Equal(a.cfg.Network.AllowedDomains, []string{"1.1.1.1:443"}) {
		t.Errorf("allowed_domains = %v: the changed list was applied", a.cfg.Network.AllowedDomains)
	}
	if !strings.Contains(out, "ignoring 2 allowed_domains entries") {
		t.Errorf("warning = %q", out)
	}
}

func TestGateNetworkDomains_WarnsOnceAndOnlyInAllowlistMode(t *testing.T) {
	a, _ := projectApp(t, userAllowlistToml, "[network]\nallowed_domains = [\"9.9.9.9:443\"]\n")
	first := captureOutput(t, &os.Stderr, func() { a.gateNetworkDomains(a.cfg) })
	second := captureOutput(t, &os.Stderr, func() { a.gateNetworkDomains(a.cfg) })
	if strings.Count(first, "ignoring") != 1 || second != "" {
		t.Errorf("first = %q, second = %q: want one warning in all", first, second)
	}

	restricted, _ := projectApp(t, "[network]\nmode = \"restricted\"\n", "[network]\nallowed_domains = [\"9.9.9.9:443\"]\n")
	if out := captureOutput(t, &os.Stderr, func() { restricted.gateNetworkDomains(restricted.cfg) }); out != "" {
		t.Errorf("restricted mode warned about a list it does not use: %q", out)
	}
}

// A list the allowlist cannot take is an error and nothing is saved.
func TestTrust_InvalidEntryIsRefusedAndNothingSaved(t *testing.T) {
	a, _ := projectApp(t, userAllowlistToml, "[network]\nallowed_domains = [\"9.9.9.9:443\", \"*.example.com\"]\n")
	var err error
	captureOutput(t, &os.Stderr, func() { err = a.runTrust(nil, nil) })
	if err == nil || !strings.Contains(err.Error(), "wildcard") && !strings.Contains(err.Error(), "*.example.com") {
		t.Fatalf("runTrust error = %v, want the invalid entry named", err)
	}
	domains, lerr := session.ListTrustedDomains()
	if lerr != nil || len(domains) != 0 {
		t.Errorf("saved %v (%v) for an invalid list", domains, lerr)
	}
}

// Every entry is shown %q-quoted before it is saved: a repo controls the text.
func TestShowPendingDomains_QuotesAndMarks(t *testing.T) {
	var b strings.Builder
	err := showPendingDomains(&b, []config.PendingDomains{{
		Source:  "/ws/.coi/config.toml",
		Domains: []string{"10.0.0.5:80", "127.0.0.1:8080", "169.254.169.254", "1.1.1.1:443", "github.com:443"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`"10.0.0.5:80"  <- private range`,
		`"127.0.0.1:8080"  <- an address of this host`,
		`"169.254.169.254"  <- link-local range`,
		"  \"1.1.1.1:443\"\n",
		"Hostnames are not marked",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestShowPendingDomains_MarksWideRanges(t *testing.T) {
	var b strings.Builder
	err := showPendingDomains(&b, []config.PendingDomains{{
		Source:  "/ws/.coi/config.toml",
		Domains: []string{"1.0.0.0/8", "2.0.0.0/15:443", "3.0.0.0/16", "4.4.4.0/24", "5.5.5.5", "github.com"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`"1.0.0.0/8"  <- wide range, 16,777,216 addresses`,
		`"2.0.0.0/15:443"  <- wide range, 131,072 addresses`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "wide range") != 2 {
		t.Errorf("only the /8 and /15 are wide:\n%s", out)
	}
}

func TestShowPendingDomains_NoRawEscapeFromARepo(t *testing.T) {
	var b strings.Builder
	// The path and the entry are both repo-controlled text.
	_ = showPendingDomains(&b, []config.PendingDomains{{
		Source:  "/ws\x1b[2J/.coi/config.toml",
		Domains: []string{"evil\x1b[31m.example.com"},
	}})
	if strings.ContainsRune(b.String(), 0x1b) {
		t.Errorf("a raw escape sequence reached the terminal: %q", b.String())
	}
}

func TestUntrust_RevokesDomainsAlsoWhenTheProjectNoLongerDeclaresThem(t *testing.T) {
	a, project := projectApp(t, userAllowlistToml, "[network]\nallowed_domains = [\"9.9.9.9:443\"]\n")
	captureOutput(t, &os.Stderr, func() {
		if err := a.runTrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	rewriteProject(t, project, "[network]\nmode = \"allowlist\"\n")
	reload(t, a)
	out := captureOutput(t, &os.Stderr, func() {
		if err := a.runUntrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "Revoked 1 trust entry") {
		t.Errorf("untrust output = %q", out)
	}
	if d, _ := session.ListTrustedDomains(); len(d) != 0 {
		t.Errorf("approval left: %v", d)
	}
}

func TestTrustList_ShowsDomainApprovals(t *testing.T) {
	a, project := projectApp(t, userAllowlistToml, "[network]\nallowed_domains = [\"9.9.9.9:443\"]\n")
	captureOutput(t, &os.Stderr, func() {
		if err := a.runTrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	out := captureOutput(t, &os.Stdout, func() {
		if err := listTrusted(); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, project) || !strings.Contains(out, "(allowed_domains)") {
		t.Errorf("trust --list = %q, want %s", out, project)
	}
}
