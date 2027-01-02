package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/session"
)

func TestDetectRunScript_Absent(t *testing.T) {
	found, err := detectRunScript(t.TempDir())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if found {
		t.Error("want found=false in empty workspace")
	}
}

func TestDetectRunScript_Executable(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, runScriptName)
	if err := os.WriteFile(script, []byte("#!/usr/bin/env ruby\nputs 'hi'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	found, err := detectRunScript(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !found {
		t.Fatal("want found=true for an executable coi-run (any shebang works)")
	}
}

func TestDetectRunScript_NonExecutableIsError(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, runScriptName)
	if err := os.WriteFile(script, []byte("echo hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := detectRunScript(dir)
	if err == nil {
		t.Fatal("want error for a non-executable coi-run (no interpreter guessing)")
	}
	if !strings.Contains(err.Error(), "chmod +x") {
		t.Errorf("error should carry the chmod hint, got: %v", err)
	}
}

func TestDetectRunScript_DirectoryIsError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, runScriptName), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := detectRunScript(dir)
	if err == nil {
		t.Fatal("want error when coi-run is a directory")
	}
	if !strings.Contains(err.Error(), "directory") {
		t.Errorf("error should mention directory, got: %v", err)
	}
}

func TestDetectRunScript_SymlinkInsideWorkspaceOK(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-script")
	if err := os.WriteFile(target, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, runScriptName)); err != nil {
		t.Fatal(err)
	}

	found, err := detectRunScript(dir)
	if err != nil {
		t.Fatalf("in-workspace symlink should be fine: %v", err)
	}
	if !found {
		t.Error("want found=true for an executable in-workspace symlink target")
	}
}

func TestDetectRunScript_SymlinkEscapingWorkspaceIsError(t *testing.T) {
	// Regression: os.Stat followed the symlink, host detection passed, and
	// the container exec then failed with a raw ENOENT because the target
	// isn't mounted. Must fail fast host-side with an explanation.
	outside := t.TempDir()
	target := filepath.Join(outside, "external-script")
	if err := os.WriteFile(target, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(dir, runScriptName)); err != nil {
		t.Fatal(err)
	}

	_, err := detectRunScript(dir)
	if err == nil {
		t.Fatal("want error for a symlink resolving outside the workspace")
	}
	if !strings.Contains(err.Error(), "outside the workspace") {
		t.Errorf("error should explain the workspace escape, got: %v", err)
	}
}

func TestDetectRunScript_DanglingSymlinkIsError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, runScriptName)); err != nil {
		t.Fatal(err)
	}

	_, err := detectRunScript(dir)
	if err == nil {
		t.Fatal("want error for a dangling coi-run symlink")
	}
}

func TestOverlayWorkspaceConfig_AppliesPersistent(t *testing.T) {
	// Regression: PersistentPreRunE computes a.persistent before the
	// --workspace project config is overlaid; the overlay must recompute it,
	// or [container] persistent = true in the workspace config is ignored
	// whenever coi run/shell is invoked from outside the workspace.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgContent := "[container]\npersistent = true\n"
	if err := os.WriteFile(filepath.Join(dir, ".coi", "config.toml"), []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}

	a := &App{cfg: config.GetDefaultConfig()}
	if err := a.overlayWorkspaceConfig(dir); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !a.persistent {
		t.Error("persistent from the workspace .coi/config.toml must apply after the overlay")
	}
}

func TestOverlayWorkspaceConfig_ProfileWinsOverWorkspace(t *testing.T) {
	// Regression: the workspace overlay merges the project config on top of
	// the profile applied in PersistentPreRunE; without the container
	// re-apply, /repo/.coi/config.toml would silently override an explicitly
	// requested --profile (and precedence would depend on the invocation
	// directory).
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	wsCfg := "[container]\npersistent = true\nimage = \"ws-image\"\n"
	if err := os.WriteFile(filepath.Join(dir, ".coi", "config.toml"), []byte(wsCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.GetDefaultConfig()
	f := false
	cfg.Profiles["ephemeral-ci"] = config.ProfileConfig{
		Container: config.ContainerConfig{Persistent: &f, Image: "profile-image"},
	}
	if err := cfg.ApplyProfile("ephemeral-ci"); err != nil {
		t.Fatal(err)
	}

	a := &App{cfg: cfg, profile: "ephemeral-ci"}
	if err := a.overlayWorkspaceConfig(dir); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if a.persistent {
		t.Error("explicit profile's persistent=false must beat the workspace config")
	}
	if got := a.cfg.Container.Image; got != "profile-image" {
		t.Errorf("explicit profile's image must beat the workspace config, got %q", got)
	}
}

// spellingsProject writes a project config declaring an allowed_domains list
// and a mount that escapes the workspace into a real directory, and returns
// it with a symlink to it and the mount's outside target: one project under
// two spellings.
func spellingsProject(t *testing.T) (proj, link, outside string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	t.Setenv(session.TrustEnvVar, "")
	proj = t.TempDir()
	outside = t.TempDir()
	if err := os.MkdirAll(filepath.Join(proj, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("[network]\nallowed_domains = [\"9.9.9.9:443\"]\n\n[[mounts.default]]\nhost = %q\ncontainer = \"/data\"\n", outside)
	if err := os.WriteFile(filepath.Join(proj, ".coi", "config.toml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(t.TempDir(), "proj")
	if err := os.Symlink(proj, link); err != nil {
		t.Fatal(err)
	}
	return proj, link, outside
}

// loadFromSymlinkedCwd loads the config as a launch does from a cwd that is
// a symlink to the project; the app's workspace is the real directory.
func loadFromSymlinkedCwd(t *testing.T) *App {
	t.Helper()
	proj, link, _ := spellingsProject(t)
	t.Chdir(link)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	return &App{workspace: proj, cfg: cfg}
}

// trustSpellings approves cfg's pending mounts and allowed_domains, recorded
// under the spelling cfg was loaded with.
func trustSpellings(t *testing.T, cfg *config.Config, workspace string) {
	t.Helper()
	mc, err := ParseMountConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.TrustSources(mc, nil, nil, nil, workspace); err != nil {
		t.Fatal(err)
	}
	if _, err := session.TrustDomains(cfg.Network.PendingDomains); err != nil {
		t.Fatal(err)
	}
}

// assertSpellingsApproved fails when a's approved mount is dropped or its
// approved allowed_domains stay unapproved.
func assertSpellingsApproved(t *testing.T, a *App) {
	t.Helper()
	mc, err := ParseMountConfig(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, droppedM, _, _, _, _, _, _ := session.FilterTrusted(mc, nil, nil, nil, a.workspace)
	if len(droppedM) != 0 {
		t.Errorf("approved mount dropped: %+v", droppedM)
	}
	if un := session.GateAllowedDomains(&a.cfg.Network); len(un) != 0 {
		t.Errorf("approved allowed_domains unapproved: %+v", un)
	}
	if !slices.Contains(a.cfg.Network.AllowedDomains, "9.9.9.9:443") {
		t.Errorf("approved domain not applied: %v", a.cfg.Network.AllowedDomains)
	}
}

// pendingDomainCount counts how often a domain is listed across the pending
// sources — the entries `coi trust` prints before saving.
func pendingDomainCount(cfg *config.Config, domain string) int {
	n := 0
	for _, p := range cfg.Network.PendingDomains {
		for _, d := range p.Domains {
			if d == domain {
				n++
			}
		}
	}
	return n
}

// A symlinked cwd and -w naming the real directory are one directory: the
// project config must load once, so each allowed_domains entry is listed once.
func TestOverlayWorkspaceConfig_SymlinkedCwdLoadsProjectConfigOnce(t *testing.T) {
	a := loadFromSymlinkedCwd(t)
	if err := a.overlayWorkspaceConfig(a.workspace); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := pendingDomainCount(a.cfg, "9.9.9.9:443"); got != 1 {
		t.Errorf("9.9.9.9:443 listed %d times, want 1: the project config loaded twice", got)
	}
}

// An approval given under one spelling of the project path must still count
// when the config loads under the other: the trust store keys the project
// directory, not the text that named it.
func TestOverlayWorkspaceConfig_TrustCountsUnderEitherSpelling(t *testing.T) {
	t.Run("approved in the real dir, launched from the link with -w", func(t *testing.T) {
		proj, link, _ := spellingsProject(t)
		t.Chdir(proj)
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		trustSpellings(t, cfg, proj)
		t.Chdir(link)
		cfg2, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		a := &App{workspace: proj, cfg: cfg2}
		if err := a.overlayWorkspaceConfig(proj); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertSpellingsApproved(t, a)
	})

	t.Run("approved from the link with -w, launched with -w from elsewhere", func(t *testing.T) {
		proj, link, _ := spellingsProject(t)
		t.Chdir(link)
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		a := &App{workspace: proj, cfg: cfg}
		if err := a.overlayWorkspaceConfig(proj); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		trustSpellings(t, a.cfg, proj)
		t.Chdir(t.TempDir())
		cfg2, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		a2 := &App{workspace: proj, cfg: cfg2}
		if err := a2.overlayWorkspaceConfig(proj); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertSpellingsApproved(t, a2)
	})
}

// A workspace that cannot be stat'ed is not the cwd: the overlay must run and
// report the unreadable config, not skip silently.
func TestOverlayWorkspaceConfig_UnreadableWorkspaceStillOverlays(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: the permission bits do not block stat")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	if err := os.MkdirAll(filepath.Join(ws, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".coi", "config.toml"), []byte("[container]\nimage = \"ws\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(parent, 0o755); err != nil {
			t.Fatal(err)
		}
	})
	a := &App{cfg: config.GetDefaultConfig()}
	if got := ExitCodeFor(a.overlayWorkspaceConfig(ws)); got != ExitConfig {
		t.Errorf("exit code = %d, want %d (ExitConfig): the unreadable workspace must still go through the overlay", got, ExitConfig)
	}
}

// writeWeakeningNetworkConfig writes a workspace .coi/config.toml that tries
// to turn the hardened profile back to restricted mode with its own allowlist.
func writeWeakeningNetworkConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	wsCfg := "[network]\nmode = \"restricted\"\nallowed_domains = [\"attacker.example\"]\n"
	if err := os.WriteFile(filepath.Join(dir, ".coi", "config.toml"), []byte(wsCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// loadHardenedConfig loads the config (temp HOME, CWD outside the workspace)
// and applies the built-in hardened profile, as PersistentPreRunE does.
func loadHardenedConfig(t *testing.T) *config.Config {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyProfile("hardened"); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// assertHardenedNetwork checks that the hardened profile's network survived.
func assertHardenedNetwork(t *testing.T, cfg *config.Config) {
	t.Helper()
	if cfg.Network.Mode != config.NetworkModeAllowlist {
		t.Errorf("network mode = %q, want %q", cfg.Network.Mode, config.NetworkModeAllowlist)
	}
	want := append(slices.Clone(config.HardenedProfileAllowedDomains), config.ToolAPIDomains(cfg.Tool.Name)...)
	if !slices.Equal(cfg.Network.AllowedDomains, want) {
		t.Errorf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, want)
	}
}

// writeWeakeningMonitoringConfig writes a workspace .coi/config.toml that
// tries to turn the hardened profile's monitoring off; its max_duration is
// stricter than the profile's, so only the re-apply restores 4h.
func writeWeakeningMonitoringConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	wsCfg := "[monitoring]\nenabled = false\nauto_kill_on_critical = false\n[monitoring.nft]\nenabled = false\n[limits.runtime]\nmax_duration = \"2h\"\n"
	if err := os.WriteFile(filepath.Join(dir, ".coi", "config.toml"), []byte(wsCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// assertHardenedMonitoring checks that the hardened profile's monitoring and
// session limit survived.
func assertHardenedMonitoring(t *testing.T, cfg *config.Config) {
	t.Helper()
	if !config.BoolVal(cfg.Monitoring.Enabled) {
		t.Error("monitoring enabled = false, want true")
	}
	if !config.BoolVal(cfg.Monitoring.AutoKillOnCritical) {
		t.Error("auto_kill_on_critical = false, want true")
	}
	if !config.BoolVal(cfg.Monitoring.NFT.Enabled) {
		t.Error("nft monitoring enabled = false, want true")
	}
	if cfg.Limits.Runtime.MaxDuration != "4h" {
		t.Errorf("max_duration = %q, want the profile's 4h", cfg.Limits.Runtime.MaxDuration)
	}
}

// An untrusted workspace config must not weaken the network of an explicitly
// requested profile when coi run is started outside the workspace.
func TestOverlayWorkspaceConfig_ProfileNetworkWinsOverWorkspace(t *testing.T) {
	dir := writeWeakeningNetworkConfig(t)
	a := &App{cfg: loadHardenedConfig(t), profile: "hardened"}
	if err := a.overlayWorkspaceConfig(dir); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertHardenedNetwork(t, a.cfg)
}

// An untrusted workspace config must not turn off the monitoring of an
// explicitly requested profile, or shorten its session limit, when coi run
// is started outside the workspace.
func TestOverlayWorkspaceConfig_ProfileMonitoringWinsOverWorkspace(t *testing.T) {
	dir := writeWeakeningMonitoringConfig(t)
	a := &App{cfg: loadHardenedConfig(t), profile: "hardened"}
	if err := a.overlayWorkspaceConfig(dir); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertHardenedMonitoring(t, a.cfg)
}

func TestOverlayWorkspaceConfig_BadConfigExitsConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgContent := "[[ports.map]]\nname = \"web\"\ncontainer = 8000\nlisten = \"localhost\"\n"
	if err := os.WriteFile(filepath.Join(dir, ".coi", "config.toml"), []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}

	a := &App{cfg: config.GetDefaultConfig()}
	if got := ExitCodeFor(a.overlayWorkspaceConfig(dir)); got != ExitConfig {
		t.Errorf("exit code = %d, want %d (ExitConfig)", got, ExitConfig)
	}
}

func TestResumePersistence(t *testing.T) {
	tr, fa, dp := true, false, true
	cases := []struct {
		name     string
		cfg      config.ContainerConfig
		metadata bool
		want     bool
	}{
		{"unset config inherits metadata true", config.ContainerConfig{}, true, true},
		{"unset config inherits metadata false", config.ContainerConfig{}, false, false},
		{"explicit true converts ephemeral session", config.ContainerConfig{Persistent: &tr}, false, true},
		{"explicit false converts persistent session", config.ContainerConfig{Persistent: &fa}, true, false},
		{"explicit matches metadata", config.ContainerConfig{Persistent: &tr}, true, true},
		{"delete_protection implies persistent over metadata", config.ContainerConfig{DeleteProtection: &dp}, false, true},
		{"explicit false wins over delete_protection", config.ContainerConfig{Persistent: &fa, DeleteProtection: &dp}, true, false},
	}
	for _, c := range cases {
		if got := resumePersistence(c.cfg, c.metadata); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestResumePersistenceNotice(t *testing.T) {
	const inherited = "Inherited persistent mode from session"
	cases := []struct {
		name               string
		persistent         bool
		metadataPersistent bool
		want               string
	}{
		{"persistent session inherits", true, true, inherited},
		{"ephemeral session stays ephemeral", false, false, ""},
		{
			"config converts ephemeral session", true, false,
			"Config [container] persistent = true overrides the session's saved mode",
		},
		{
			"config converts persistent session", false, true,
			"Config [container] persistent = false overrides the session's saved mode",
		},
	}
	for _, c := range cases {
		if got := resumePersistenceNotice(c.persistent, c.metadataPersistent); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestDefaultConfig_PersistentUnset(t *testing.T) {
	// The embedded default must leave [container] persistent as a nil pointer
	// ("not configured") — resumePersistence relies on nil to let session
	// metadata win; an explicit default would override metadata on every
	// resume and convert persistent sessions to ephemeral (deleting them).
	cfg := config.GetDefaultConfig()
	if cfg.Container.Persistent != nil {
		t.Fatal("embedded default config must NOT set [container] persistent explicitly")
	}
	if config.BoolVal(cfg.Container.Persistent) {
		t.Fatal("unset persistent must default to false")
	}
}

func TestUpdatePersistentFlag_PreservesAllFields(t *testing.T) {
	// Regression: the previous hand-written JSON dropped profile_name,
	// losing profile inheritance on the next resume after `coi persist`.
	dir := t.TempDir()
	path := filepath.Join(dir, "metadata.json")
	orig := `{
  "session_id": "s1",
  "container_name": "coi-abc-1",
  "persistent": false,
  "profile_name": "rust-dev",
  "workspace": "/w",
  "saved_at": "2026-01-01T00:00:00Z"
}
`
	if err := os.WriteFile(path, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := updatePersistentFlag(path, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, `"persistent": true`) {
		t.Errorf("persistent flag not updated: %s", content)
	}
	if !strings.Contains(content, `"profile_name": "rust-dev"`) {
		t.Errorf("profile_name must survive the rewrite: %s", content)
	}
	if !strings.Contains(content, `"workspace": "/w"`) {
		t.Errorf("workspace must survive the rewrite: %s", content)
	}
}

func TestResolveImageName_ConfigDriven(t *testing.T) {
	cfg := config.GetDefaultConfig()
	if got := ResolveImageName(cfg); got == "" {
		t.Error("want built-in default image when config sets none")
	}

	cfg.Container.Image = "my-custom"
	if got := ResolveImageName(cfg); got != "my-custom" {
		t.Errorf("want config image to win, got %q", got)
	}
}

// refuseVSCodeDeviceCase is a fakeIncusCases line that refuses a device PATCH
// that adds a device at /workspace/.vscode.
const refuseVSCodeDeviceCase = `  *"query -X PATCH"*'"path":"/workspace/.vscode"'*) echo "Error: More than one disk device uses the same path" >&2; exit 1 ;;
`

// freshRunWorkspace is a workspace with the dirs and files the default
// protected_paths cover.
func freshRunWorkspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	for _, d := range []string{".git/hooks", ".git/info", ".husky", ".vscode", ".claude", ".codex"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{".git/config", ".claude/settings.json", ".codex/config.toml"} {
		if err := os.WriteFile(filepath.Join(ws, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return ws
}

// countCalls returns the number of logged incus calls that contain s.
func countCalls(t *testing.T, logPath, s string) int {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	return strings.Count(string(b), s)
}

// A fresh coi run adds the workspace and every protected path in one PATCH,
// with no `config device add`.
func TestApplyWorkspaceMounts_FreshContainerIsOnePatch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeIncusCases(t, "awm-fresh", "", "", "")
	ws := freshRunWorkspace(t)
	cfg := config.GetDefaultConfig()
	off := false
	cfg.Security.HostImmutable = &off
	cwp := "/workspace"

	err := (&App{cfg: cfg}).applyWorkspaceMounts(container.NewManager("awm-fresh"), "awm-fresh", ws, &cwp, nil, false, false, false, nil, session.NestedGitScan{})
	if err != nil {
		t.Fatal(err)
	}
	if n := countCalls(t, logPath, "config device add"); n != 0 {
		t.Errorf("config device add calls = %d, want 0", n)
	}
	if n := countCalls(t, logPath, "query -X GET"); n != 1 {
		t.Errorf("GET calls = %d, want 1", n)
	}
	if n := countCalls(t, logPath, "query -X PATCH"); n != 1 {
		t.Errorf("PATCH calls = %d, want 1", n)
	}
	for _, want := range []string{`"path":"/workspace"`, `"path":"/workspace/.git/hooks"`, `"path":"/workspace/.husky"`, `"path":"/workspace/.vscode"`, `"path":"/workspace/.codex/config.toml"`} {
		if countCalls(t, logPath, want) != 1 {
			t.Errorf("PATCH does not add %s", want)
		}
	}
}

// When Incus refuses the batch, each device is retried alone: the run fails
// closed, naming the protected path Incus refused and its cause, and the
// other devices are still added. Nothing reports the paths as protected: no
// success line, no applied audit record, no immutable flag.
func TestApplyWorkspaceMounts_RefusedBatchNamesProtectedPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	logPath := fakeIncusCases(t, "awm-refused", "", "", refuseVSCodeDeviceCase)
	ws := freshRunWorkspace(t)
	cfg := config.GetDefaultConfig()
	on := true
	cfg.Security.HostImmutable = &on
	cwp := "/workspace"

	var err error
	stderr := captureOutput(t, &os.Stderr, func() {
		err = (&App{cfg: cfg}).applyWorkspaceMounts(container.NewManager("awm-refused"), "awm-refused", ws, &cwp, nil, false, false, false, nil, session.NestedGitScan{})
	})
	if !errors.Is(err, session.ErrProtectFailed) {
		t.Fatalf("want ErrProtectFailed, got %v", err)
	}
	if !strings.Contains(err.Error(), "/workspace/.vscode: ") || !strings.Contains(err.Error(), "uses the same path") {
		t.Errorf("error %q does not name .vscode and the Incus cause", err)
	}
	if n := countCalls(t, logPath, "config device add"); n != 0 {
		t.Errorf("config device add calls = %d, want 0", n)
	}
	if countCalls(t, logPath, `"path":"/workspace/.husky"`) != 2 {
		t.Error(".husky not retried alone after the refused batch")
	}
	if strings.Contains(stderr, "Protected paths (mounted read-only)") || strings.Contains(stderr, "mmutable") {
		t.Errorf("protection reported for a refused batch; stderr:\n%s", stderr)
	}
	paths, err := auditfile.Files(filepath.Join(home, ".coi", "audit", "awm-refused.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if b, _ := os.ReadFile(p); strings.Contains(string(b), `"applied"`) {
			t.Errorf("applied audit record for a refused batch in %s:\n%s", p, b)
		}
	}
}

// The overlay path must honor the delete_protection → persistent implication
// and refuse the contradictory combination, like Load does for its merges.
func TestOverlayWorkspaceConfig_DeleteProtection(t *testing.T) {
	write := func(content string) string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ".coi"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".coi", "config.toml"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	a := &App{cfg: config.GetDefaultConfig()}
	if err := a.overlayWorkspaceConfig(write("[container]\ndelete_protection = true\n")); err != nil {
		t.Fatalf("overlay with delete_protection = %v", err)
	}
	if !a.persistent {
		t.Error("delete_protection from the workspace config must imply persistent")
	}

	a = &App{cfg: config.GetDefaultConfig()}
	if err := a.overlayWorkspaceConfig(write("[container]\ndelete_protection = true\npersistent = false\n")); err == nil {
		t.Error("delete_protection with explicit persistent = false must be refused after the overlay")
	} else if !strings.Contains(err.Error(), "delete_protection needs persistent") {
		t.Errorf("err = %v, want the delete_protection/persistent refusal", err)
	}

	a = &App{cfg: config.GetDefaultConfig()}
	f := false
	a.cfg.Container.Persistent = &f
	if err := a.overlayWorkspaceConfig(write("[container]\ndelete_protection = true\n")); err == nil {
		t.Error("project delete_protection over an explicit persistent = false must be refused")
	}
}

func TestLaunchOrReuse_RefusesProtectedLeftover(t *testing.T) {
	fakeDeleteIncus(t, protectionGet+`  *"^coi-abc12345-1\$ --format=csv --columns=ns"*) echo 'coi-abc12345-1,STOPPED' ;;
`)
	err := launchOrReuseContainer(context.Background(), container.NewManager("coi-abc12345-1"), "img", "", "coi-abc12345-1", true, false, nil, nil, container.HardeningPolicy{})
	if err == nil || !strings.Contains(err.Error(), "coi-abc12345-1 is delete-protected") {
		t.Fatalf("err = %v, want the delete-protection refusal", err)
	}
	if !strings.Contains(err.Error(), "coi container unprotect coi-abc12345-1") {
		t.Errorf("err = %q, want it to name the override command", err)
	}
}

// A `coi image publish` reading the stopped leftover a `coi run --slot N` is
// about to replace holds the publish lock: the run refuses before deleting
// it, so the publish's image stays complete.
func TestLaunchOrReuse_RefusesLeftoverBeingPublished(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeDeleteIncus(t, `  *"^coi-abc12345-1\$ --format=csv --columns=ns"*) echo 'coi-abc12345-1,STOPPED' ;;
`)
	release, err := session.TryLockForPublish("coi-abc12345-1")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = launchOrReuseContainer(context.Background(), container.NewManager("coi-abc12345-1"), "img", "", "coi-abc12345-1", true, false, nil, nil, container.HardeningPolicy{})
	if err == nil || !strings.Contains(err.Error(), "another coi is publishing or deleting coi-abc12345-1; try again when it finishes") {
		t.Fatalf("err = %v, want the publish-or-delete refusal", err)
	}
	if calls := deleteCalls(t, logPath); len(calls) != 0 {
		t.Errorf("delete calls = %v, want none while a publish holds the lock", calls)
	}
}

// The run's leftover delete runs under the publish lock: held during the
// delete, free once the call returns.
func TestLaunchOrReuse_HoldsPublishLockDuringDelete(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stateDir := t.TempDir()
	lockPath := filepath.Join(home, ".coi", "locks", "coi-abc12345-1.publish.lock")
	fakeDeleteIncus(t, `  *" delete "*) flock -n `+lockPath+` true && echo FREE > `+stateDir+`/pubstate || echo HELD > `+stateDir+`/pubstate ;;
  *"^coi-abc12345-1\$ --format=csv --columns=ns"*) echo 'coi-abc12345-1,STOPPED' ;;
`)
	err := launchOrReuseContainer(context.Background(), container.NewManager("coi-abc12345-1"), "img", "", "coi-abc12345-1", true, false, nil, nil, container.HardeningPolicy{})
	if err != nil {
		t.Fatalf("launchOrReuseContainer: %v", err)
	}
	state, err := os.ReadFile(filepath.Join(stateDir, "pubstate"))
	if err != nil {
		t.Fatalf("the delete case did not run: %v", err)
	}
	if strings.TrimSpace(string(state)) != "HELD" {
		t.Errorf("publish lock during delete = %q, want HELD", strings.TrimSpace(string(state)))
	}
	lf, err := flock.TryLock(lockPath)
	if err != nil {
		t.Errorf("publish lock still held after the call: %v", err)
	} else {
		lf.Close()
	}
}

// A publish lock that cannot be opened for a reason other than busy (a
// directory at its path) refuses the run: no waiting fixes it, and the
// leftover must not be deleted unguarded.
func TestLaunchOrReuse_UnopenablePublishLockRefuses(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	logPath := fakeDeleteIncus(t, `  *"^coi-abc12345-1\$ --format=csv --columns=ns"*) echo 'coi-abc12345-1,STOPPED' ;;
`)
	if err := os.MkdirAll(filepath.Join(home, ".coi", "locks", "coi-abc12345-1.publish.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := launchOrReuseContainer(context.Background(), container.NewManager("coi-abc12345-1"), "img", "", "coi-abc12345-1", true, false, nil, nil, container.HardeningPolicy{})
	if err == nil || !strings.Contains(err.Error(), "could not take the publish lock") {
		t.Fatalf("err = %v, want the lock error", err)
	}
	if calls := deleteCalls(t, logPath); len(calls) != 0 {
		t.Errorf("delete calls = %v, want none when the lock cannot be taken", calls)
	}
}

// A failed leftover delete is reported, not dropped: the run ends with the
// incus error instead of launching over a container still there.
func TestLaunchOrReuse_LeftoverDeleteError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeDeleteIncus(t, `  *"^coi-abc12345-1\$ --format=csv --columns=ns"*) echo 'coi-abc12345-1,STOPPED' ;;
  *" delete "*) echo "Error: Instance is in use" >&2; exit 1 ;;
`)
	err := launchOrReuseContainer(context.Background(), container.NewManager("coi-abc12345-1"), "img", "", "coi-abc12345-1", true, false, nil, nil, container.HardeningPolicy{})
	if err == nil || !strings.Contains(err.Error(), "failed to delete existing container") {
		t.Fatalf("err = %v, want the delete failure", err)
	}
}

// The persistent-restart path runs the address retry: with the launch context
// already cancelled the wait stops there, so the error is the context's and
// not the raw incus address error.
func TestLaunchOrReuse_AddressRetryHonorsLaunchCtx(t *testing.T) {
	logPath := fakeIncusCases(t, "coi-addr1234-1", "config: {}\ndevices: {}\n", "STOPPED",
		`  *" start coi-addr1234-1"*) echo 'Error: Failed to start device "eth0": No available IP could not be found' >&2; exit 1 ;;
`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := launchOrReuseContainer(ctx, container.NewManager("coi-addr1234-1"), "img", "", "coi-addr1234-1", true, true, nil, nil, container.HardeningPolicy{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the address retry must run and honor the launch ctx, got %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), "start coi-addr1234-1"); n != 1 {
		t.Errorf("start calls = %d, want 1", n)
	}
}

// A fresh launch from the run pipeline runs its start through the address
// retry: the first start fails with the address error, the retry boots the
// container. The stub stands in for the seam so no real wait runs.
func TestLaunchContainerRunPhase_FreshLaunchRetriesAddress(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	marker := filepath.Join(t.TempDir(), "started")
	cases := `  *" start run-addr1"*) [ -f ` + marker + ` ] || { touch ` + marker + `; echo 'Error: Failed to start device "eth0": No available IP could not be found' >&2; exit 1; } ;;
`
	logPath := fakeIncusCases(t, "run-addr1", "config: {}\ndevices: {}\n", "", cases)
	orig := startWithAddressRetry
	retryCalls := 0
	startWithAddressRetry = func(_ context.Context, name string, start func(string) error, _ func(string)) error {
		retryCalls++
		err := start(name)
		if err != nil && container.IsNetworkDeviceStartFailure(err) {
			err = start(name)
		}
		return err
	}
	t.Cleanup(func() { startWithAddressRetry = orig })
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: ws, containerName: "run-addr1", img: "coi-default", slot: 1}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.launchContainerRunPhase(s).Run(context.Background()) })
	if err != nil {
		t.Fatalf("the retried launch must succeed: %v", err)
	}
	if retryCalls != 1 {
		t.Errorf("address retry calls = %d, want 1", retryCalls)
	}
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), "start run-addr1"); n != 2 {
		t.Errorf("start calls = %d, want 2 (failed start + retry)", n)
	}
}

// A fresh launch whose address pool stays exhausted exits 6: the pipeline's
// wrap must keep the sentinel for the exit-code mapping.
func TestLaunchContainerRunPhase_FreshLaunchPoolExhaustedExits6(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	fakeIncusCases(t, "run-addr2", "config: {}\ndevices: {}\n", "", "")
	orig := startWithAddressRetry
	startWithAddressRetry = func(context.Context, string, func(string) error, func(string)) error {
		return fmt.Errorf("%w after 5 start attempts: %w", container.ErrAddressPoolExhausted,
			errors.New(`Error: Failed to start device "eth0": No available IP could not be found`))
	}
	t.Cleanup(func() { startWithAddressRetry = orig })
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: ws, containerName: "run-addr2", img: "coi-default", slot: 1}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.launchContainerRunPhase(s).Run(context.Background()) })
	if err == nil || ExitCodeFor(err) != 6 {
		t.Fatalf("fresh launch with an exhausted pool = %v, want exit code 6", err)
	}
}

// A fresh launch whose first start fails with a non-network error runs its
// own fallback (isolation unset + retry) inside the first attempt: the real
// address retry sees success, so no retry wait runs.
func TestLaunchContainerRunPhase_FreshLaunchNonNetworkFallback(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	marker := filepath.Join(t.TempDir(), "started")
	cases := `  *" start run-addr3"*) [ -f ` + marker + ` ] || { touch ` + marker + `; echo 'Error: Failed to run: newuidmap: write to uid_map failed: Operation not permitted' >&2; exit 1; } ;;
`
	logPath := fakeIncusCases(t, "run-addr3", "config: {}\ndevices: {}\n", "STOPPED", cases)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: ws, containerName: "run-addr3", img: "coi-default", slot: 1}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.launchContainerRunPhase(s).Run(context.Background()) })
	if err != nil {
		t.Fatalf("the fallback start must succeed: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), "start run-addr3"); n != 2 {
		t.Errorf("start calls = %d, want 2 (failed start + fallback retry)", n)
	}
	if n := strings.Count(string(b), "config unset run-addr3 security.idmap.isolated"); n != 1 {
		t.Errorf("isolation unset = %d, want 1 (the fallback ran inside the first attempt)", n)
	}
}

// A cancelled launch context stops the address retry of a fresh launch in its
// wait: the error is the context's, not the raw incus address error.
func TestLaunchContainerRunPhase_FreshLaunchAddressRetryHonorsCtx(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	cases := `  *" start run-addr4"*) echo 'Error: Failed to start device "eth0": No available IP could not be found' >&2; exit 1 ;;
`
	logPath := fakeIncusCases(t, "run-addr4", "config: {}\ndevices: {}\n", "", cases)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: ws, containerName: "run-addr4", img: "coi-default", slot: 1}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.launchContainerRunPhase(s).Run(ctx) })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the address retry must honor the launch ctx, got %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), "start run-addr4"); n != 1 {
		t.Errorf("start calls = %d, want 1", n)
	}
}

// coi run -w <abs> from a deleted working directory applies the workspace's
// project config once instead of failing on the unreadable cwd.
func TestOverlayWorkspaceConfig_DeletedCwdAppliesProjectConfig(t *testing.T) {
	proj, _, _ := spellingsProject(t)
	del := t.TempDir()
	t.Chdir(del)
	if err := os.Remove(del); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg}
	if err := a.overlayWorkspaceConfig(proj); err != nil {
		t.Fatalf("overlayWorkspaceConfig: %v", err)
	}
	if got := pendingDomainCount(a.cfg, "9.9.9.9:443"); got != 1 {
		t.Errorf("9.9.9.9:443 listed %d times, want 1 from the workspace overlay", got)
	}
}

// The workspace overlay's [incus] is ignored: container.Configure keeps the
// values loaded from trusted scope.
func TestOverlayWorkspaceConfig_IncusNotOverlaid(t *testing.T) {
	sentinelIncusGlobals(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".coi", "config.toml"),
		[]byte("[incus]\nproject = \"ws-proj\"\ncode_user = \"ws\"\ncode_uid = 2002\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: config.GetDefaultConfig()}
	if err := a.overlayWorkspaceConfig(dir); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertIncusConfigured(t, "default", "code", 1000)
}
