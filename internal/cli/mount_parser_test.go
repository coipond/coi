package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// launchContainerRunPhase refuses a [[mounts]] source that contains ~/.coi
// or lies in it before any Incus launch or restart call, for a stopped
// persistent container and for a fresh one.
func TestLaunchContainerRunPhase_RefusesCoiDirMountSource(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  string
		persist bool
	}{
		{"stopped persistent container", "STOPPED", true},
		{"fresh container", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			ws := t.TempDir()
			logPath := fakeIncusCases(t, "run-mount",
				"config:\n  user.coi.persistent: \"true\"\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n",
				tt.status, "")
			cfg := config.GetDefaultConfig()
			cfg.Network.Mode = config.NetworkModeOpen
			cfg.Security.DisableProtection = true
			cfg.Mounts.Default = []config.MountEntry{
				{Host: filepath.Join(home, ".coi"), Container: "/mnt/coi"},
			}
			a := &App{cfg: cfg, persistent: tt.persist}
			s := &runState{absWorkspace: ws, containerName: "run-mount", img: "coi-default", slot: 1}

			_, err := a.launchContainerRunPhase(s).Run(context.Background())
			if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
				t.Fatalf("err = %v, want the coi-dir mount refusal", err)
			}
			if ExitCodeFor(err) != ExitConfig {
				t.Errorf("exit code = %d, want ExitConfig", ExitCodeFor(err))
			}
			b, _ := os.ReadFile(logPath)
			log := string(b)
			for _, verb := range []string{"init run-mount", "start run-mount", "device add run-mount"} {
				if strings.Contains(log, verb) {
					t.Errorf("want no %q before the refusal; calls:\n%s", verb, log)
				}
			}
		})
	}
}

// The trusted setting allows a stopped persistent container to restart with
// such a mount.
func TestLaunchContainerRunPhase_AllowCoiDirMountsRestarts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	fakeIncusCases(t, "run-mount",
		"config:\n  user.coi.persistent: \"true\"\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n",
		"STOPPED", "")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	on := true
	cfg.Security.AllowCoiDirMounts = &on
	cfg.Mounts.Default = []config.MountEntry{
		{Host: filepath.Join(home, ".coi"), Container: "/mnt/coi"},
	}
	a := &App{cfg: cfg, persistent: true}
	s := &runState{absWorkspace: ws, containerName: "run-mount", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
		t.Fatalf("with allow_coi_dir_mounts = true: err = %v, want the restart to proceed", err)
	}
}

// An unapproved project mount pointing at ~/.coi is dropped by the trust
// gate, so the run is not refused: the gate's warning is the answer there.
func TestLaunchContainerRunPhase_UnapprovedProjectMountNotRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	fakeIncusCases(t, "run-mount",
		"config:\n  user.coi.persistent: \"true\"\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n",
		"STOPPED", "")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Mounts.Default = []config.MountEntry{{
		Host: filepath.Join(home, ".coi"), Container: "/mnt/coi",
		Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml"),
	}}
	a := &App{cfg: cfg, persistent: true}
	s := &runState{absWorkspace: ws, containerName: "run-mount", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
		t.Fatalf("err = %v, want the dropped project mount to pass unchecked", err)
	}
}
