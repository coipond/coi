package config

import (
	"os"
	"path/filepath"
	"testing"
)

const refusedProjectConfig = `
[network]
mode = "open"

[defaults.env_commands]
TOKEN = "echo secret"

[security]
protected_paths = [".vscode"]
`

// writeProjectConfig writes content as <dir>/.coi/config.toml.
func writeProjectConfig(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, ".coi", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// refusedSettings returns the recorded refusals by setting.
func refusedSettings(t *testing.T) map[string]UntrustedRefusal {
	t.Helper()
	out := map[string]UntrustedRefusal{}
	for _, r := range UntrustedRefusals() {
		out[r.Setting] = r
	}
	return out
}

func TestUntrustedRefusals_ProjectConfig(t *testing.T) {
	resetRefusals()
	t.Cleanup(resetRefusals)
	path := writeProjectConfig(t, t.TempDir(), refusedProjectConfig)
	if err := loadConfigFileScoped(GetDefaultConfig(), path, false); err != nil {
		t.Fatalf("loadConfigFileScoped: %v", err)
	}
	got := refusedSettings(t)
	for _, setting := range []string{"network.mode=open", "env_commands", "security.protected_paths"} {
		r, ok := got[setting]
		if !ok {
			t.Errorf("no refusal recorded for %s; got %+v", setting, got)
			continue
		}
		if r.Source != path || r.Reason == "" {
			t.Errorf("%s: refusal = %+v, want source %s and a reason", setting, r, path)
		}
	}
}

func TestUntrustedRefusals_TrustedConfigRecordsNothing(t *testing.T) {
	resetRefusals()
	t.Cleanup(resetRefusals)
	path := writeProjectConfig(t, t.TempDir(), refusedProjectConfig)
	if err := loadConfigFileScoped(GetDefaultConfig(), path, true); err != nil {
		t.Fatalf("loadConfigFileScoped: %v", err)
	}
	if got := UntrustedRefusals(); len(got) != 0 {
		t.Errorf("trusted config recorded refusals: %+v", got)
	}
}

func TestUntrustedRefusals_ProjectProfile(t *testing.T) {
	resetRefusals()
	t.Cleanup(resetRefusals)
	root, cfgPath := writeProfile(t, untrustedProfileConfig)
	if err := loadProfileDirectories(GetDefaultConfig(), root, false); err != nil {
		t.Fatalf("loadProfileDirectories: %v", err)
	}
	got := refusedSettings(t)
	for _, setting := range []string{"network.mode=open", "network.allow_local_network_access=true"} {
		if r, ok := got[setting]; !ok || r.Source != cfgPath {
			t.Errorf("%s: refusal = %+v (found %v), want source %s", setting, r, ok, cfgPath)
		}
	}
}

func TestUntrustedRefusals_ResetOnLoad(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	workspace := t.TempDir()
	writeProjectConfig(t, workspace, refusedProjectConfig)
	t.Chdir(workspace)
	t.Cleanup(resetRefusals)

	noteRefusal("/old/config.toml", "stale", "from an earlier load")
	if _, err := LoadWithoutProfiles(); err != nil {
		t.Fatalf("LoadWithoutProfiles: %v", err)
	}
	got := refusedSettings(t)
	if _, ok := got["stale"]; ok {
		t.Error("a refusal from an earlier load survived the next load")
	}
	if _, ok := got["network.mode=open"]; !ok {
		t.Errorf("the project config's refusal is missing: %+v", got)
	}
}
