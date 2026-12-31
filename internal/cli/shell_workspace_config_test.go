package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
)

// A bad .coi/config.toml in the --workspace or alias workspace exits like any
// other config error, through the shell pipeline's error wrapping.
func TestResolveWorkspacePhase_BadProjectConfigExitsConfig(t *testing.T) {
	writeBad := func(t *testing.T, ws string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(ws, ".coi"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, ".coi", "config.toml"), []byte("this is = not valid toml ][\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("workspace", func(t *testing.T) {
		a, cmd, _ := newResumeTestApp(t, "")
		a.workspace = t.TempDir()
		writeBad(t, a.workspace)
		err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{}))
		if got := ExitCodeFor(err); got != ExitConfig {
			t.Errorf("exit code = %d, want %d (ExitConfig); err: %v", got, ExitConfig, err)
		}
	})

	t.Run("alias", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		ws := t.TempDir()
		writeBad(t, ws)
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

		a, cmd, _ := newResumeTestApp(t, "")
		a.workspace = ws
		err = (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{aliasArg: "proj"}))
		if got := ExitCodeFor(err); got != ExitConfig {
			t.Errorf("exit code = %d, want %d (ExitConfig); err: %v", got, ExitConfig, err)
		}
	})
}

// A symlinked cwd and -w naming the real directory are one directory: the
// resolve-workspace phase must not load the project config a second time, so
// each allowed_domains entry is listed once.
func TestResolveWorkspacePhase_SymlinkedCwdLoadsProjectConfigOnce(t *testing.T) {
	a := loadFromSymlinkedCwd(t)
	cmd := &cobra.Command{Use: "shell"}
	cmd.Flags().StringVar(&a.profile, "profile", "", "")
	if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := pendingDomainCount(a.cfg, "9.9.9.9:443"); got != 1 {
		t.Errorf("9.9.9.9:443 listed %d times, want 1: the project config loaded twice", got)
	}
}

// The resolve-workspace phase must keep an approval given under one spelling
// of the project path counting when the config loads under the other.
func TestResolveWorkspacePhase_TrustCountsUnderEitherSpelling(t *testing.T) {
	launch := func(t *testing.T, cfg *config.Config, proj string) *App {
		t.Helper()
		a := &App{workspace: proj, cfg: cfg}
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", "", "")
		if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{})); err != nil {
			t.Fatal(err)
		}
		return a
	}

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
		assertSpellingsApproved(t, launch(t, cfg2, proj))
	})

	t.Run("approved from the link with -w, launched with -w from elsewhere", func(t *testing.T) {
		proj, link, _ := spellingsProject(t)
		t.Chdir(link)
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		trustSpellings(t, launch(t, cfg, proj).cfg, proj)
		t.Chdir(t.TempDir())
		cfg2, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		assertSpellingsApproved(t, launch(t, cfg2, proj))
	})
}

// An untrusted -w workspace config must not weaken the network of an
// explicitly requested --profile when coi shell is started outside it.
func TestResolveWorkspacePhase_ProfileNetworkWinsOverWorkspace(t *testing.T) {
	dir := writeWeakeningNetworkConfig(t)
	a := &App{cfg: loadHardenedConfig(t), workspace: dir}
	cmd := &cobra.Command{Use: "shell"}
	cmd.Flags().StringVar(&a.profile, "profile", "", "")
	if err := cmd.Flags().Set("profile", "hardened"); err != nil {
		t.Fatal(err)
	}
	if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertHardenedNetwork(t, a.cfg)
}

// An untrusted -w or alias workspace config must not turn off the monitoring
// of an explicitly requested --profile when coi shell is started outside it.
func TestResolveWorkspacePhase_ProfileMonitoringWinsOverWorkspace(t *testing.T) {
	newCmd := func(a *App) *cobra.Command {
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", "", "")
		if err := cmd.Flags().Set("profile", "hardened"); err != nil {
			t.Fatal(err)
		}
		return cmd
	}

	t.Run("workspace", func(t *testing.T) {
		dir := writeWeakeningMonitoringConfig(t)
		a := &App{cfg: loadHardenedConfig(t), workspace: dir}
		if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(newCmd(a), &shellState{})); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertHardenedMonitoring(t, a.cfg)
	})

	t.Run("alias", func(t *testing.T) {
		dir := writeWeakeningMonitoringConfig(t)
		cfg := loadHardenedConfig(t)
		reg, err := alias.Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.Register("proj", dir, ""); err != nil {
			t.Fatal(err)
		}
		if err := reg.Save(); err != nil {
			t.Fatal(err)
		}
		a := &App{cfg: cfg, workspace: dir}
		if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(newCmd(a), &shellState{aliasArg: "proj"})); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertHardenedMonitoring(t, a.cfg)
	})
}

// coi shell <alias> run from inside the alias's own project must not overlay
// the project config a second time: the double merge doubled list settings,
// and one [[mounts.default]] entry then conflicted with its own copy.
func TestResolveWorkspacePhase_AliasInOwnProjectLoadsProjectConfigOnce(t *testing.T) {
	registerAlias := func(t *testing.T, ws string) {
		t.Helper()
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
	}
	launch := func(t *testing.T, ws string) *App {
		t.Helper()
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		a := &App{workspace: ws, cfg: cfg}
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", "", "")
		if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{aliasArg: "proj"})); err != nil {
			t.Fatalf("resolve-workspace: %v", err)
		}
		return a
	}

	t.Run("cwd is the alias workspace", func(t *testing.T) {
		proj, _, _ := spellingsProject(t)
		registerAlias(t, proj)
		t.Chdir(proj)
		a := launch(t, proj)
		if got := pendingDomainCount(a.cfg, "9.9.9.9:443"); got != 1 {
			t.Errorf("9.9.9.9:443 listed %d times, want 1: the project config loaded twice", got)
		}
	})

	t.Run("cwd is a symlink to the alias workspace", func(t *testing.T) {
		proj, link, _ := spellingsProject(t)
		registerAlias(t, proj)
		t.Chdir(link)
		a := launch(t, proj)
		if got := pendingDomainCount(a.cfg, "9.9.9.9:443"); got != 1 {
			t.Errorf("9.9.9.9:443 listed %d times, want 1: the project config loaded twice", got)
		}
	})

	t.Run("launched from elsewhere the alias workspace config still applies", func(t *testing.T) {
		proj, _, _ := spellingsProject(t)
		registerAlias(t, proj)
		t.Chdir(t.TempDir())
		a := launch(t, proj)
		if got := pendingDomainCount(a.cfg, "9.9.9.9:443"); got != 1 {
			t.Errorf("9.9.9.9:443 listed %d times, want 1 from the alias workspace overlay", got)
		}
	})
}

// -w naming the alias workspace through a symlink is the same directory: the
// launch must not warn that -w was ignored.
func TestResolveWorkspacePhase_WorkspaceFlagSpellingOfAliasWorkspaceNoWarning(t *testing.T) {
	launch := func(t *testing.T, proj, flagWorkspace string) string {
		t.Helper()
		reg, err := alias.Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.Register("proj", proj, ""); err != nil {
			t.Fatal(err)
		}
		if err := reg.Save(); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		a := &App{cfg: cfg}
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", "", "")
		cmd.Flags().StringVar(&a.workspace, "workspace", "", "")
		if err := cmd.Flags().Set("workspace", flagWorkspace); err != nil {
			t.Fatal(err)
		}
		return captureOutput(t, &os.Stderr, func() {
			if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{aliasArg: "proj"})); err != nil {
				t.Errorf("resolve-workspace: %v", err)
			}
		})
	}

	t.Run("symlinked spelling of the alias workspace", func(t *testing.T) {
		proj, link, _ := spellingsProject(t)
		t.Chdir(t.TempDir())
		if out := launch(t, proj, link); strings.Contains(out, "ignoring -w") {
			t.Errorf("a -w spelling of the alias workspace warned: %q", out)
		}
	})

	t.Run("another directory still warns", func(t *testing.T) {
		proj, _, outside := spellingsProject(t)
		t.Chdir(t.TempDir())
		if out := launch(t, proj, outside); !strings.Contains(out, "ignoring -w") {
			t.Errorf("a -w naming another directory must warn: %q", out)
		}
	})
}

// From a deleted working directory (a removed worktree), an absolute -w
// still names a readable workspace: the launch must apply its project
// config once instead of failing on the unreadable cwd. config.Load read
// no project config there, so the overlay cannot load the same file twice.
func TestResolveWorkspacePhase_DeletedCwdStillAppliesProjectConfig(t *testing.T) {
	deletedCwd := func(t *testing.T) {
		t.Helper()
		del := t.TempDir()
		t.Chdir(del)
		if err := os.Remove(del); err != nil {
			t.Fatal(err)
		}
	}
	launch := func(t *testing.T, proj, aliasArg string) *App {
		t.Helper()
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		a := &App{workspace: proj, cfg: cfg}
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", "", "")
		if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{aliasArg: aliasArg})); err != nil {
			t.Fatalf("resolve-workspace: %v", err)
		}
		return a
	}

	t.Run("alias with -w", func(t *testing.T) {
		proj, _, _ := spellingsProject(t)
		reg, err := alias.Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.Register("proj", proj, ""); err != nil {
			t.Fatal(err)
		}
		if err := reg.Save(); err != nil {
			t.Fatal(err)
		}
		deletedCwd(t)
		a := launch(t, proj, "proj")
		if got := pendingDomainCount(a.cfg, "9.9.9.9:443"); got != 1 {
			t.Errorf("9.9.9.9:443 listed %d times, want 1 from the alias workspace overlay", got)
		}
	})

	t.Run("no alias with -w", func(t *testing.T) {
		proj, _, _ := spellingsProject(t)
		deletedCwd(t)
		a := launch(t, proj, "")
		if got := pendingDomainCount(a.cfg, "9.9.9.9:443"); got != 1 {
			t.Errorf("9.9.9.9:443 listed %d times, want 1 from the workspace overlay", got)
		}
	})
}

// sentinelIncusGlobals sets the container package's [incus] globals to a
// sentinel and restores them when the test ends, so a launch path that skips
// its container.Configure call fails the test instead of keeping values an
// earlier test left behind.
func sentinelIncusGlobals(t *testing.T) {
	t.Helper()
	origProject, origUser, origUID := container.IncusProject, container.CodeUser, container.CodeUID
	t.Cleanup(func() { container.Configure(origProject, origUser, origUID) })
	container.Configure("sentinel-project", "sentinel-user", 9999)
}

// assertIncusConfigured checks that container.Configure last ran with these
// values.
func assertIncusConfigured(t *testing.T, project, codeUser string, codeUID int) {
	t.Helper()
	if container.IncusProject != project || container.CodeUser != codeUser || container.CodeUID != codeUID {
		t.Errorf("container globals = %q/%q/%d, want %q/%q/%d",
			container.IncusProject, container.CodeUser, container.CodeUID, project, codeUser, codeUID)
	}
}

// incusScopedSetup points HOME at a user config with its own [incus] values
// and returns a workspace whose .coi/config.toml sets different ones.
func incusScopedSetup(t *testing.T) (ws string, cfg *config.Config) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Chdir(t.TempDir())
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".coi", "config.toml"), "[incus]\nproject = \"user-proj\"\ncode_user = \"user\"\ncode_uid = 1001\n")
	ws = t.TempDir()
	write(filepath.Join(ws, ".coi", "config.toml"), "[incus]\nproject = \"ws-proj\"\ncode_user = \"ws\"\ncode_uid = 2002\n")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	return ws, cfg
}

// The resolve-workspace phase must pass the trusted [incus] values to
// container.Configure whether the workspace came from -w or an alias: the
// workspace config's [incus] is ignored.
func TestResolveWorkspacePhase_IncusFromTrustedScopeOnly(t *testing.T) {
	newCmd := func(a *App) *cobra.Command {
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", "", "")
		return cmd
	}

	t.Run("workspace", func(t *testing.T) {
		sentinelIncusGlobals(t)
		ws, cfg := incusScopedSetup(t)
		a := &App{cfg: cfg, workspace: ws}
		if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(newCmd(a), &shellState{})); err != nil {
			t.Fatalf("resolve-workspace: %v", err)
		}
		assertIncusConfigured(t, "user-proj", "user", 1001)
	})

	t.Run("alias", func(t *testing.T) {
		sentinelIncusGlobals(t)
		ws, cfg := incusScopedSetup(t)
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
		a := &App{cfg: cfg, workspace: ws}
		if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(newCmd(a), &shellState{aliasArg: "proj"})); err != nil {
			t.Fatalf("resolve-workspace: %v", err)
		}
		assertIncusConfigured(t, "user-proj", "user", 1001)
	})
}
