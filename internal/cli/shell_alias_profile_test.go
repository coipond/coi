package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// launchAndRegister runs the profile resolution of a coi shell launch for the
// workspace ws with [container] alias "proj", then registers the alias.
func launchAndRegister(t *testing.T, a *App, cmd *cobra.Command, sessionsDir, ws, aliasArg string) {
	t.Helper()
	a.workspace = ws
	a.cfg.Container.Alias = "proj"
	s := &shellState{aliasArg: aliasArg}
	if _, err := a.resolveWorkspacePhase(cmd, s).Run(t.Context()); err != nil {
		t.Fatalf("resolve-workspace: %v", err)
	}
	if _, _, err := a.resolveResumeAndProfile(cmd, sessionsDir, s.absWorkspace); err != nil {
		t.Fatalf("resolveResumeAndProfile: %v", err)
	}
	if err := a.registerShellAlias(s.absWorkspace); err != nil {
		t.Fatalf("registerShellAlias: %v", err)
	}
}

func savedAliasProfile(t *testing.T) string {
	t.Helper()
	reg, err := alias.Load()
	if err != nil {
		t.Fatal(err)
	}
	entry := reg.Lookup("proj")
	if entry == nil {
		t.Fatal("alias proj was not registered")
	}
	return entry.Profile
}

// A profile that came only from [defaults] profile is not saved into the alias
// registry, so a later change of the default applies to coi shell <alias>.
func TestRegisterShellAlias_DefaultProfileNotSaved(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()

	a, cmd, sessionsDir := newResumeTestApp(t, "work")
	launchAndRegister(t, a, cmd, sessionsDir, ws, "")
	if a.profile != "work" {
		t.Fatalf("a.profile = %q, want the default %q", a.profile, "work")
	}
	if got := savedAliasProfile(t); got != "" {
		t.Errorf("saved alias profile = %q, want none", got)
	}

	a, cmd, sessionsDir = newResumeTestApp(t, "resumed")
	launchAndRegister(t, a, cmd, sessionsDir, ws, "proj")
	if a.profile != "resumed" {
		t.Errorf("coi shell proj ran profile %q, want the new default %q", a.profile, "resumed")
	}
	if got := savedAliasProfile(t); got != "" {
		t.Errorf("saved alias profile = %q, want none", got)
	}
}

// A default-only launch keeps the profile the alias entry already has.
func TestRegisterShellAlias_DefaultProfileKeepsSavedProfile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	reg, err := alias.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("proj", ws, "resumed"); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}

	a, cmd, sessionsDir := newResumeTestApp(t, "work")
	launchAndRegister(t, a, cmd, sessionsDir, ws, "")
	if got := savedAliasProfile(t); got != "resumed" {
		t.Errorf("saved alias profile = %q, want %q", got, "resumed")
	}
}

// An explicit --profile is saved, also when [defaults] profile is set.
func TestRegisterShellAlias_ExplicitProfileSaved(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()

	a, cmd, sessionsDir := newResumeTestApp(t, "resumed")
	if err := cmd.Flags().Set("profile", "work"); err != nil {
		t.Fatal(err)
	}
	if err := a.cfg.ApplyProfile("work"); err != nil {
		t.Fatal(err)
	}
	launchAndRegister(t, a, cmd, sessionsDir, ws, "")
	if got := savedAliasProfile(t); got != "work" {
		t.Errorf("saved alias profile = %q, want %q", got, "work")
	}
}

// A resume of a session whose profile came only from [defaults] profile does
// not save that profile into the alias registry either.
func TestRegisterShellAlias_ResumedDefaultProfileNotSaved(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()

	a, cmd, sessionsDir := newResumeTestApp(t, "work")
	launchAndRegister(t, a, cmd, sessionsDir, ws, "")
	s := &shellState{sessionID: "sess2", sessionsDir: sessionsDir, absWorkspace: ws, result: &session.SetupResult{ContainerName: "coi-abcd1234-1"}}
	if err := a.saveEarlyMetadata(s); err != nil {
		t.Fatal(err)
	}

	a, cmd, _ = newResumeTestApp(t, "work")
	if err := cmd.Flags().Set("resume", "sess2"); err != nil {
		t.Fatal(err)
	}
	launchAndRegister(t, a, cmd, sessionsDir, ws, "")
	if a.profile != "work" {
		t.Fatalf("a.profile = %q, want the resumed %q", a.profile, "work")
	}
	if got := savedAliasProfile(t); got != "" {
		t.Errorf("saved alias profile = %q, want none", got)
	}

	a, cmd, _ = newResumeTestApp(t, "resumed")
	launchAndRegister(t, a, cmd, sessionsDir, ws, "proj")
	if a.profile != "resumed" {
		t.Errorf("coi shell proj ran profile %q, want the new default %q", a.profile, "resumed")
	}
}

// A resumed session's profile that the user chose is saved.
func TestRegisterShellAlias_ResumedProfileSaved(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()

	a, cmd, sessionsDir := newResumeTestApp(t, "work")
	if err := cmd.Flags().Set("resume", "sess1"); err != nil {
		t.Fatal(err)
	}
	launchAndRegister(t, a, cmd, sessionsDir, ws, "")
	if got := savedAliasProfile(t); got != "resumed" {
		t.Errorf("saved alias profile = %q, want %q", got, "resumed")
	}
}

// The session cleanup saves the final metadata; it must keep the mark of a
// default-only profile so a later resume does not save it into the alias.
func TestShellCleanupOptions_ProfileFromDefault(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	s := &shellState{result: &session.SetupResult{}}

	a, cmd, sessionsDir := newResumeTestApp(t, "work")
	launchAndRegister(t, a, cmd, sessionsDir, ws, "")
	if opts := a.shellCleanupOptions(s); opts.ProfileName != "work" || !opts.ProfileFromDefault {
		t.Errorf("cleanup profile = %q, from default %v; want %q, true", opts.ProfileName, opts.ProfileFromDefault, "work")
	}

	a, cmd, sessionsDir = newResumeTestApp(t, "")
	if err := cmd.Flags().Set("resume", "sess1"); err != nil {
		t.Fatal(err)
	}
	launchAndRegister(t, a, cmd, sessionsDir, ws, "")
	if opts := a.shellCleanupOptions(s); opts.ProfileName != "resumed" || opts.ProfileFromDefault {
		t.Errorf("cleanup profile = %q, from default %v; want %q, false", opts.ProfileName, opts.ProfileFromDefault, "resumed")
	}
}

// An alias conflict after Setup still hands back the session teardown, which
// clears the container's host-side immutable flags.
func TestFinishShellSetup_AliasConflictReturnsTeardown(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncusCases(t, "coi-conflict-1", "config: {}\ndevices: {}\n", "", "")
	reg, err := alias.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("proj", t.TempDir(), ""); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(home, ".coi", "immutable-locks", "coi-conflict-1.json")
	if err := os.MkdirAll(filepath.Dir(manifest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte(`{"container_name":"coi-conflict-1","workspace":"`+t.TempDir()+`","paths":[".vscode"]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	a := &App{cfg: config.GetDefaultConfig()}
	a.cfg.Container.Alias = "proj"
	s := &shellState{sessionID: "sess-c", sessionsDir: t.TempDir(), absWorkspace: t.TempDir(), result: &session.SetupResult{ContainerName: "coi-conflict-1"}}
	td, err := a.finishShellSetup(s)
	if err == nil || !strings.Contains(err.Error(), "alias conflict") {
		t.Fatalf("err = %v, want the alias conflict", err)
	}
	if td == nil {
		t.Fatal("no teardown returned with the alias conflict")
	}
	captureOutput(t, &os.Stderr, td)
	if _, err := os.Stat(manifest); !os.IsNotExist(err) {
		t.Errorf("immutable manifest kept after the teardown: %v", err)
	}
}
