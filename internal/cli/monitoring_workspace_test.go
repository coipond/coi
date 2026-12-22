package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// writeWorkspaceMonitoring writes a workspace .coi/config.toml with toml and
// returns the workspace.
func writeWorkspaceMonitoring(t *testing.T, toml string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".coi", "config.toml"), []byte(toml), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// weakeningMonitoringConfig is a workspace config that tries to turn every
// monitoring control off.
const weakeningMonitoringConfig = `
[monitoring]
enabled = false
auto_pause_on_high = false
auto_kill_on_critical = false
forensics_on_kill = false
reverse_shell_one_liners = "off"
file_read_threshold_mb = 1000000.0
[monitoring.nft]
enabled = false
`

func assertHardenedMonitoringKept(t *testing.T, cfg *config.Config) {
	t.Helper()
	m := cfg.Monitoring
	if !config.BoolVal(m.Enabled) || !config.BoolVal(m.AutoPauseOnHigh) || !config.BoolVal(m.AutoKillOnCritical) || !config.BoolVal(m.NFT.Enabled) {
		t.Errorf("hardened monitoring turned off: enabled=%v pause=%v kill=%v nft=%v",
			config.BoolVal(m.Enabled), config.BoolVal(m.AutoPauseOnHigh), config.BoolVal(m.AutoKillOnCritical), config.BoolVal(m.NFT.Enabled))
	}
	if got := config.StringVal(m.ReverseShellOneLiners); got == "off" {
		t.Errorf("reverse_shell_one_liners = %q", got)
	}
	if m.FileReadThresholdMB == 1000000 {
		t.Errorf("file_read_threshold_mb raised to %v", m.FileReadThresholdMB)
	}
}

// An untrusted -w workspace config must not turn monitoring off for an
// explicitly requested --profile when coi shell is started outside it.
func TestResolveWorkspacePhase_ProfileMonitoringWinsOverWorkspace_AllControls(t *testing.T) {
	dir := writeWorkspaceMonitoring(t, weakeningMonitoringConfig)
	a := &App{cfg: loadHardenedConfig(t), workspace: dir}
	cmd := &cobra.Command{Use: "shell"}
	cmd.Flags().StringVar(&a.profile, "profile", "", "")
	if err := cmd.Flags().Set("profile", "hardened"); err != nil {
		t.Fatal(err)
	}
	if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertHardenedMonitoringKept(t, a.cfg)
	if len(a.cfg.UntrustedRefusals()) == 0 {
		t.Error("no refusal recorded")
	}
}

// The same when coi run is started outside the workspace.
func TestOverlayWorkspaceConfig_ProfileMonitoringWinsOverWorkspace_AllControls(t *testing.T) {
	dir := writeWorkspaceMonitoring(t, weakeningMonitoringConfig)
	a := &App{cfg: loadHardenedConfig(t), profile: "hardened"}
	if err := a.overlayWorkspaceConfig(dir); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertHardenedMonitoringKept(t, a.cfg)
	if len(a.cfg.UntrustedRefusals()) == 0 {
		t.Error("no refusal recorded")
	}
}

// loadWithUserProfile loads the config with a profile "loose" under
// ~/.coi/profiles that turns the file-read threshold up, and applies it.
func loadWithUserProfile(t *testing.T) *config.Config {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Chdir(t.TempDir())
	dir := filepath.Join(home, ".coi", "profiles", "loose")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[monitoring]\nfile_read_threshold_mb = 500.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyProfile("loose"); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// An explicit --profile wins over a workspace overlay for [monitoring] as it
// does for [network]: the user's own profile may be looser than the
// workspace's stricter value.
func TestResolveWorkspacePhase_ExplicitProfileMonitoringReapplied(t *testing.T) {
	dir := writeWorkspaceMonitoring(t, "[monitoring]\nfile_read_threshold_mb = 5.0\n")
	a := &App{cfg: loadWithUserProfile(t), workspace: dir}
	cmd := &cobra.Command{Use: "shell"}
	cmd.Flags().StringVar(&a.profile, "profile", "", "")
	if err := cmd.Flags().Set("profile", "loose"); err != nil {
		t.Fatal(err)
	}
	if err := (&session.Pipeline{}).Run(t.Context(), a.resolveWorkspacePhase(cmd, &shellState{})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := a.cfg.Monitoring.FileReadThresholdMB; got != 500 {
		t.Errorf("file_read_threshold_mb = %v, want the profile's 500", got)
	}
}

func TestOverlayWorkspaceConfig_ExplicitProfileMonitoringReapplied(t *testing.T) {
	dir := writeWorkspaceMonitoring(t, "[monitoring]\nfile_read_threshold_mb = 5.0\n")
	a := &App{cfg: loadWithUserProfile(t), profile: "loose"}
	if err := a.overlayWorkspaceConfig(dir); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := a.cfg.Monitoring.FileReadThresholdMB; got != 500 {
		t.Errorf("file_read_threshold_mb = %v, want the profile's 500", got)
	}
}
