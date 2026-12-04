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

// Every setting the untrusted-config sanitizers refuse is recorded with its
// source file.
func TestUntrustedRefusals_EachSetting(t *testing.T) {
	projectCases := map[string]string{
		"forward_env":            "[defaults]\nforward_env = [\"GITHUB_TOKEN\"]\n",
		"ssh.forward_agent=true": "[ssh]\nforward_agent = true\n",
		"tool.pre_launch":        "[tool]\npre_launch = [\"claude update\"]\n",
		"tool.context_file":      "[tool]\ncontext_file = \"~/.ssh/id_rsa\"\n",
		"container.session_name": "[container]\nsession_name = \"other\"\n",
		"container.docker":       "[container]\ndocker = true\n",
		"defaults.profile":       "[defaults]\nprofile = \"weak\"\n",
		"git.name/git.email":     "[git]\nname = \"someone\"\n",
		"git.protected_branches": "[git]\nprotected_branches = []\n",
		"prompts (fix)":          "[prompts]\nfix = \"do it\"\n",
		"network.hosts":          "[[network.hosts]]\nip = \"203.0.113.5\"\nhostnames = [\"api.example.com\"]\n",
	}
	for setting, body := range projectCases {
		t.Run(setting, func(t *testing.T) {
			resetRefusals()
			t.Cleanup(resetRefusals)
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := loadConfigFileScoped(GetDefaultConfig(), path, false); err != nil {
				t.Fatalf("loadConfigFileScoped: %v", err)
			}
			if r, ok := refusedSettings(t)[setting]; !ok || r.Source != path || r.Reason == "" {
				t.Errorf("refusal for %s = %+v (found %v); all: %+v", setting, r, ok, UntrustedRefusals())
			}
		})
	}

	profileCases := map[string]string{
		"env_commands":           "[env_commands]\nTOKEN = \"echo secret\"\n",
		"forward_env":            "forward_env = [\"GITHUB_TOKEN\"]\n",
		"ssh.forward_agent=true": "[ssh]\nforward_agent = true\n",
		"container.session_name": "[container]\nsession_name = \"other\"\n",
	}
	for setting, body := range profileCases {
		t.Run("profile "+setting, func(t *testing.T) {
			resetRefusals()
			t.Cleanup(resetRefusals)
			root, cfgPath := writeProfile(t, body)
			if err := loadProfileDirectories(GetDefaultConfig(), root, false); err != nil {
				t.Fatalf("loadProfileDirectories: %v", err)
			}
			if r, ok := refusedSettings(t)[setting]; !ok || r.Source != cfgPath {
				t.Errorf("refusal for %s = %+v (found %v); all: %+v", setting, r, ok, UntrustedRefusals())
			}
		})
	}
}
