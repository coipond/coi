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

// refusedSettings returns cfg's recorded refusals by setting.
func refusedSettings(t *testing.T, cfg *Config) map[string]UntrustedRefusal {
	t.Helper()
	out := map[string]UntrustedRefusal{}
	for _, r := range cfg.UntrustedRefusals() {
		out[r.Setting] = r
	}
	return out
}

func TestUntrustedRefusals_ProjectConfig(t *testing.T) {
	path := writeProjectConfig(t, t.TempDir(), refusedProjectConfig)
	cfg := GetDefaultConfig()
	if err := loadConfigFileScoped(cfg, path, false); err != nil {
		t.Fatalf("loadConfigFileScoped: %v", err)
	}
	got := refusedSettings(t, cfg)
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
	path := writeProjectConfig(t, t.TempDir(), refusedProjectConfig)
	cfg := GetDefaultConfig()
	if err := loadConfigFileScoped(cfg, path, true); err != nil {
		t.Fatalf("loadConfigFileScoped: %v", err)
	}
	if got := cfg.UntrustedRefusals(); len(got) != 0 {
		t.Errorf("trusted config recorded refusals: %+v", got)
	}
}

func TestUntrustedRefusals_ProjectProfile(t *testing.T) {
	root, cfgPath := writeProfile(t, untrustedProfileConfig)
	cfg := GetDefaultConfig()
	if err := loadProfileDirectories(cfg, root, false); err != nil {
		t.Fatalf("loadProfileDirectories: %v", err)
	}
	got := refusedSettings(t, cfg)
	for _, setting := range []string{"network.mode=open", "network.allow_local_network_access=true"} {
		if r, ok := got[setting]; !ok || r.Source != cfgPath {
			t.Errorf("%s: refusal = %+v (found %v), want source %s", setting, r, ok, cfgPath)
		}
	}
}

// Each load returns its own refusals.
func TestUntrustedRefusals_PerLoad(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	workspace := t.TempDir()
	writeProjectConfig(t, workspace, refusedProjectConfig)
	t.Chdir(workspace)

	cfg, err := LoadWithoutProfiles()
	if err != nil {
		t.Fatalf("LoadWithoutProfiles: %v", err)
	}
	if _, ok := refusedSettings(t, cfg)["network.mode=open"]; !ok {
		t.Errorf("the project config's refusal is missing: %+v", cfg.UntrustedRefusals())
	}
	t.Chdir(t.TempDir())
	clean, err := LoadWithoutProfiles()
	if err != nil {
		t.Fatalf("LoadWithoutProfiles: %v", err)
	}
	if got := clean.UntrustedRefusals(); len(got) != 0 {
		t.Errorf("a load without project config has refusals: %+v", got)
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
		"tool.skills":            "[tool]\nskills = [\"~/.ssh\"]\n",
		"container.session_name": "[container]\nsession_name = \"other\"\n",
		"container.docker":       "[container]\ndocker = true\n",
		"defaults.profile":       "[defaults]\nprofile = \"weak\"\n",
		"git.name/git.email":     "[git]\nname = \"someone\"\n",
		"git.protected_branches": "[git]\nprotected_branches = []\n",
		"prompts (fix)":          "[prompts]\nfix = \"do it\"\n",
		"network.hosts":          "[[network.hosts]]\nip = \"203.0.113.5\"\nhostnames = [\"api.example.com\"]\n",
		"incus.project":          "[incus]\nproject = \"other\"\n",
		"incus.group":            "[incus]\ngroup = \"g\"\n",
		"incus.code_uid":         "[incus]\ncode_uid = 1234\n",
		"incus.code_user":        "[incus]\ncode_user = \"someone\"\n",
		"incus.disable_shift":    "[incus]\ndisable_shift = true\n",
	}
	for setting, body := range projectCases {
		t.Run(setting, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg := GetDefaultConfig()
			if err := loadConfigFileScoped(cfg, path, false); err != nil {
				t.Fatalf("loadConfigFileScoped: %v", err)
			}
			if r, ok := refusedSettings(t, cfg)[setting]; !ok || r.Source != path || r.Reason == "" {
				t.Errorf("refusal for %s = %+v (found %v); all: %+v", setting, r, ok, cfg.UntrustedRefusals())
			}
		})
	}

	profileCases := map[string]string{
		"env_commands":           "[env_commands]\nTOKEN = \"echo secret\"\n",
		"forward_env":            "forward_env = [\"GITHUB_TOKEN\"]\n",
		"ssh.forward_agent=true": "[ssh]\nforward_agent = true\n",
		"container.session_name": "[container]\nsession_name = \"other\"\n",
		"incus.project":          "[incus]\nproject = \"other\"\n",
		"incus.group":            "[incus]\ngroup = \"g\"\n",
		"incus.code_uid":         "[incus]\ncode_uid = 1234\n",
		"incus.code_user":        "[incus]\ncode_user = \"someone\"\n",
		"incus.disable_shift":    "[incus]\ndisable_shift = true\n",
	}
	for setting, body := range profileCases {
		t.Run("profile "+setting, func(t *testing.T) {
			root, cfgPath := writeProfile(t, body)
			cfg := GetDefaultConfig()
			if err := loadProfileDirectories(cfg, root, false); err != nil {
				t.Fatalf("loadProfileDirectories: %v", err)
			}
			if r, ok := refusedSettings(t, cfg)[setting]; !ok || r.Source != cfgPath {
				t.Errorf("refusal for %s = %+v (found %v); all: %+v", setting, r, ok, cfg.UntrustedRefusals())
			}
		})
	}
}

// An untrusted profile that inherits a trusted parent's session_name records
// the refusal with the profile's source file.
func TestUntrustedRefusals_InheritedSessionName(t *testing.T) {
	const source = "/repo/.coi/profiles/dev/config.toml"
	cfg := GetDefaultConfig()
	cfg.Profiles = map[string]ProfileConfig{
		"work": {Trusted: true, Source: "/home/u/.coi/profiles/work/config.toml", Container: ContainerConfig{SessionName: "work-session"}},
		"dev":  {Source: source, Container: ContainerConfig{SessionName: "work-session"}},
	}
	stripUntrustedInheritedSessionNames(cfg)
	got := cfg.UntrustedRefusals()
	if len(got) != 1 {
		t.Fatalf("got %d refusals, want 1: %+v", len(got), got)
	}
	if r := got[0]; r.Setting != "container.session_name" || r.Source != source || r.Reason == "" {
		t.Errorf("refusal = %+v, want container.session_name from %s with a reason", r, source)
	}
}
