package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"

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
	if err := a.saveEarlyMetadata(t.Context(), s); err != nil {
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

// An alias conflict stops coi shell before Setup creates a container, which
// the conflict would otherwise leave behind.
func TestSetupContainerPhase_AliasConflictCreatesNoContainer(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeIncusCases(t, "coi-conflict-1", "config: {}\ndevices: {}\n", "", "")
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

	a := &App{cfg: config.GetDefaultConfig()}
	a.cfg.Container.Alias = "proj"
	s := &shellState{sessionID: "sess-c", sessionsDir: t.TempDir(), absWorkspace: t.TempDir()}
	s.setupOpts.WorkspacePath = s.absWorkspace
	var td session.Teardown
	captureOutput(t, &os.Stderr, func() { td, err = a.setupContainerPhase(s).Run(t.Context()) })
	if err == nil || !strings.Contains(err.Error(), "alias conflict") {
		t.Fatalf("err = %v, want the alias conflict", err)
	}
	if td != nil {
		t.Error("teardown returned although no container was set up")
	}
	if b, _ := os.ReadFile(logPath); len(b) > 0 {
		t.Errorf("incus ran before the alias check:\n%s", b)
	}
}

// An alias another launch registered while this one set up undoes the launch:
// the undo runs, no teardown is returned, and no metadata is saved.
func TestSetupContainerPhase_AliasConflictAfterSetupUndoesLaunch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeIncusCases(t, "coi-race-1", "config: {}\ndevices: {}\n", "", "")
	ws := t.TempDir()

	undoCalls := 0
	orig := setupSession
	setupSession = func(context.Context, session.SetupOptions) (*session.SetupResult, error) {
		reg, err := alias.Load()
		if err != nil {
			return nil, err
		}
		if err := reg.Register("proj", t.TempDir(), ""); err != nil {
			return nil, err
		}
		if err := reg.Save(); err != nil {
			return nil, err
		}
		return &session.SetupResult{ContainerName: "coi-race-1", Undo: func() { undoCalls++ }}, nil
	}
	t.Cleanup(func() { setupSession = orig })

	a := &App{cfg: config.GetDefaultConfig()}
	a.cfg.Container.Alias = "proj"
	s := &shellState{sessionID: "sess-r", sessionsDir: t.TempDir(), absWorkspace: ws}
	s.setupOpts.WorkspacePath = ws
	var td session.Teardown
	var err error
	captureOutput(t, &os.Stderr, func() { td, err = a.setupContainerPhase(s).Run(t.Context()) })
	if err == nil || !strings.Contains(err.Error(), "alias conflict") {
		t.Fatalf("err = %v, want the alias conflict", err)
	}
	if td != nil {
		t.Error("a teardown was returned although the launch was undone")
	}
	if undoCalls != 1 {
		t.Errorf("undo ran %d times, want 1", undoCalls)
	}
	if m, _ := filepath.Glob(filepath.Join(s.sessionsDir, "*", "metadata.json")); len(m) > 0 {
		t.Errorf("metadata saved for the undone launch: %v", m)
	}
}

// A registered alias keeps the launch: no undo runs, the phase returns its
// teardown, and the alias points at this workspace.
func TestSetupContainerPhase_AliasRegisteredKeepsLaunch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeIncusCases(t, "coi-race-2", "config: {}\ndevices: {}\n", "", "")
	ws := t.TempDir()

	undoCalls := 0
	orig := setupSession
	setupSession = func(context.Context, session.SetupOptions) (*session.SetupResult, error) {
		return &session.SetupResult{ContainerName: "coi-race-2", Undo: func() { undoCalls++ }}, nil
	}
	t.Cleanup(func() { setupSession = orig })

	a := &App{cfg: config.GetDefaultConfig()}
	a.cfg.Container.Alias = "proj"
	s := &shellState{sessionID: "sess-k", sessionsDir: t.TempDir(), absWorkspace: ws}
	s.setupOpts.WorkspacePath = ws
	var td session.Teardown
	var err error
	captureOutput(t, &os.Stderr, func() { td, err = a.setupContainerPhase(s).Run(t.Context()) })
	if err != nil {
		t.Fatalf("err = %v, want the launch to stay", err)
	}
	if td == nil {
		t.Error("no teardown returned for a live launch")
	}
	if undoCalls != 0 {
		t.Errorf("undo ran %d times, want 0", undoCalls)
	}
	reg, err := alias.Load()
	if err != nil {
		t.Fatal(err)
	}
	if entry := reg.Lookup("proj"); entry == nil || entry.Workspace != ws {
		t.Errorf("alias proj = %+v, want workspace %q", entry, ws)
	}
}

func TestSetupContainerPhase_OwnAliasReachesSetup(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeIncusCases(t, "coi-own-1", "config: {}\ndevices: {}\n", "", `  *) echo "Error: stop here" >&2; exit 1 ;;
`)
	ws := t.TempDir()
	reg, err := alias.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("proj", ws, ""); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}

	a := &App{cfg: config.GetDefaultConfig()}
	a.cfg.Container.Alias = "proj"
	s := &shellState{sessionID: "sess-o", sessionsDir: t.TempDir(), absWorkspace: ws}
	s.setupOpts.WorkspacePath = ws
	s.setupOpts.Instance = instance.Container()
	s.setupOpts.Logger = func(string) {}
	captureOutput(t, &os.Stderr, func() { _, err = a.setupContainerPhase(s).Run(t.Context()) })
	if err != nil && strings.Contains(err.Error(), "alias conflict") {
		t.Fatalf("own alias refused: %v", err)
	}
	if b, _ := os.ReadFile(logPath); len(b) == 0 {
		t.Error("Setup never ran incus")
	}
}
