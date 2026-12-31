package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// With delete_protection the launch is persistent anyway (the implication),
// so allocateSlot must not hand back a stopped container marked persistent:
// slot allocation stays plain and the reuse decision belongs to the persistent
// path (autoAllocateSlot / the reuse reconcile).
func TestAllocateSlot_DeleteProtectionSkipsPersistedPreference(t *testing.T) {
	ws := t.TempDir()
	stopped := session.ContainerName(ws, "", 1)
	fakeDeleteIncus(t, `  *"--columns=ns,user.coi.persistent"*) echo '`+stopped+`,STOPPED,true' ;;
`)
	on := true

	dpCfg := config.GetDefaultConfig()
	dpCfg.Container.DeleteProtection = &on
	a := &App{cfg: dpCfg}
	slot, persisted, err := a.allocateSlot(ws)
	if err != nil {
		t.Fatal(err)
	}
	if persisted || slot != 2 {
		t.Errorf("with delete_protection: slot %d persisted=%v, want 2/false", slot, persisted)
	}

	plain := &App{cfg: config.GetDefaultConfig()}
	slot, persisted, err = plain.allocateSlot(ws)
	if err != nil {
		t.Fatal(err)
	}
	if !persisted || slot != 1 {
		t.Errorf("without delete_protection: slot %d persisted=%v, want 1/true", slot, persisted)
	}
}

// PersistentPreRunE computes a.persistent from the effective config: the
// delete_protection implication must apply there too, not only on the
// workspace-overlay recompute.
func TestPersistentPreRun_DeleteProtectionImpliesPersistent(t *testing.T) {
	fakeDeleteIncus(t, "")
	if err := executeWithProfiles(t, nil, noSudoConfig+"[container]\ndelete_protection = true\n", "list"); err != nil {
		t.Fatal(err)
	}
	if !app.persistent {
		t.Error("delete_protection = true must imply persistent in PersistentPreRunE")
	}
}

// The resolve-workspace phase finalizes the effective [container] after the
// workspace overlay and the profile re-apply; it must refuse the same
// conflict Load and ApplyProfile refuse.
func TestResolveWorkspacePhase_DeleteProtectionConflict(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".coi", "config.toml"), []byte("[container]\ndelete_protection = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir()) // CWD differs from the workspace, so the overlay runs

	f := false
	cfg := config.GetDefaultConfig()
	cfg.Container.Persistent = &f
	a := &App{cfg: cfg, workspace: ws}
	ph, ok := a.resolveWorkspacePhase(&cobra.Command{}, &shellState{}).(session.PhaseFunc)
	if !ok {
		t.Fatal("resolveWorkspacePhase did not return a PhaseFunc")
	}
	if _, err := ph.RunFn(context.Background()); err == nil || !strings.Contains(err.Error(), "delete_protection needs persistent") {
		t.Fatalf("err = %v, want the delete_protection/persistent refusal", err)
	} else if ExitCodeFor(err) != ExitConfig {
		t.Errorf("exit code = %d, want ExitConfig", ExitCodeFor(err))
	}
}

// A setup that ends with the exhausted-pool chain exits 6: the phase's wrap
// must keep the sentinel through the pipeline for the exit-code mapping. The
// stub returns exactly what session.Setup returns when its start phase
// exhausted the address pool.
func TestSetupContainerPhase_AddressPoolExhaustedExits6(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	orig := setupSession
	setupSession = func(context.Context, session.SetupOptions) (*session.SetupResult, error) {
		return nil, fmt.Errorf("failed to start container: %w",
			fmt.Errorf("%w after 5 start attempts: %w", container.ErrAddressPoolExhausted,
				errors.New(`Error: Failed to start device "eth0": No available IP could not be found`)))
	}
	t.Cleanup(func() { setupSession = orig })

	a := &App{cfg: config.GetDefaultConfig()}
	s := &shellState{sessionID: "sess-pool", sessionsDir: t.TempDir(), absWorkspace: ws}
	s.setupOpts.WorkspacePath = ws
	var err error
	captureOutput(t, &os.Stderr, func() {
		err = runPipelineWithSignals(context.Background(), &session.Pipeline{}, a.setupContainerPhase(s))
	})
	if got := ExitCodeFor(err); got != 6 {
		t.Fatalf("setup-container with an exhausted pool = %v, exit code %d, want 6", err, got)
	}
}

// The shell must hand the session id to the setup options: the session-mark
// phase records it in a container the launch creates, so a crash-resume
// into that container finds a mark naming the session.
func TestConfigureSessionPhase_PassesSessionID(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"coi-default"}]}]' ;;
`)
	a := &App{cfg: loadOnDemandWithProfiles(t, "", nil)}
	cmd := &cobra.Command{Use: "shell"}
	cmd.Flags().StringVar(&a.profile, "profile", "", "")
	cmd.Flags().StringVar(&a.resume, "resume", "", "")
	cmd.Flags().StringVar(&a.continueSession, "continue", "", "")
	cmd.Flags().IntVar(&a.slot, "slot", 0, "")
	s := &shellState{absWorkspace: t.TempDir()}
	teardown, err := a.configureSessionPhase(cmd, s).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer teardown()
	if s.setupOpts.SessionID == "" || s.setupOpts.SessionID != s.sessionID {
		t.Errorf("SetupOptions.SessionID = %q, want the shell's session id %q", s.setupOpts.SessionID, s.sessionID)
	}
}

// The launch profile reaches session.Setup, which records it for a session
// saved without metadata of its own and repeats it in the resume command.
func TestConfigureSessionPhase_PassesProfile(t *testing.T) {
	for _, fromDefault := range []bool{false, true} {
		t.Run(fmt.Sprintf("from default %v", fromDefault), func(t *testing.T) {
			fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"coi-default"}]}]' ;;
`)
			a := &App{cfg: loadOnDemandWithProfiles(t, "", nil)}
			cmd := &cobra.Command{Use: "shell"}
			cmd.Flags().StringVar(&a.profile, "profile", "", "")
			cmd.Flags().StringVar(&a.resume, "resume", "", "")
			cmd.Flags().StringVar(&a.continueSession, "continue", "", "")
			cmd.Flags().IntVar(&a.slot, "slot", 0, "")
			a.profile, a.profileFromDefault = "work", fromDefault
			s := &shellState{absWorkspace: t.TempDir()}
			teardown, err := a.configureSessionPhase(cmd, s).Run(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer teardown()
			if s.setupOpts.ProfileName != "work" || s.setupOpts.ProfileFromDefault != fromDefault {
				t.Errorf("SetupOptions profile = %q from default %v, want %q from default %v", s.setupOpts.ProfileName, s.setupOpts.ProfileFromDefault, "work", fromDefault)
			}
		})
	}
}
