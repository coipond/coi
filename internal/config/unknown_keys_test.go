package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func loadTestConfigFile(t *testing.T, body string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := GetDefaultConfig()
	return loadConfigFileScoped(cfg, path, true)
}

func TestConfigFile_UnknownKeysRejected(t *testing.T) {
	cases := map[string]string{
		"[shell]\nuse_tmux = false\n":                       "shell.use_tmux",
		"[container]\nimagee = \"x\"\n":                     "container.imagee",
		"[shell.tmux]\nmouse = true\n":                      "shell.tmux.mouse",
		"bogus = 1\n[tool]\nbogus2 = \"x\"\n":               "bogus, tool.bogus2",
		"[network.logging]\nenabled = true\npath = \"x\"\n": "network.logging",
		// mounts decode through a custom UnmarshalTOML, which hides its
		// subtree from Undecoded; the mount decoder rejects typos itself.
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n":                          "mounts.readonlye",
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\n[[mounts]]\nhost = \"/h2\"\nshiftt = true\n": "mounts.shiftt",
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\nshiftt = true\n":           "mounts.readonlye, mounts.shiftt",
		"[[mounts.default]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n":                  "mounts.default.readonlye",
		"[mounts]\ndefault = [{ host = \"/h\", container = \"/c\", shiftt = true }]\n":               "mounts.default.shiftt",
		"mounts = [{ host = \"/h\", container = \"/c\", readonlye = true }]\n":                       "mounts.readonlye",
		"[mounts]\ndefault = []\nreadonlye = true\n":                                                 "mounts.readonlye",
	}
	for body, want := range cases {
		err := loadTestConfigFile(t, body)
		if err == nil || !strings.HasSuffix(err.Error(), "unknown key(s): "+want) {
			t.Errorf("%q: want unknown-key error naming %q, got %v", body, want, err)
		}
	}
}

func TestConfigFile_KnownKeysAccepted(t *testing.T) {
	for _, body := range []string{
		"[shell.tmux]\nenabled = false\nright_click_menu = true\n",
		"[prompts]\ninline = \"do the thing\"\ntriage = { file = \"prompts/triage.md\" }\n",
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonly = true\nshift = false\n",
		"[mounts]\ndefault = [{ host = \"/h\", container = \"/c\", readonly = false, shift = true }]\n",
		"mounts = [{ host = \"/h\", container = \"/c\" }]\n",
	} {
		if err := loadTestConfigFile(t, body); err != nil {
			t.Errorf("%q: want it to load, got %v", body, err)
		}
	}
}

// The shipped configs must not contain keys the loader would now reject.
func TestShippedConfigs_NoUnknownKeys(t *testing.T) {
	for name, data := range map[string][]byte{
		"embedded default": EmbeddedDefaultConfig,
		"starter":          EmbeddedStarterConfig,
	} {
		var cfg Config
		md, err := toml.Decode(string(data), &cfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if u := md.Undecoded(); len(u) > 0 {
			t.Errorf("%s config has keys the loader rejects: %v", name, u)
		}
	}
}

// A removed section fails a profile too; it is not dropped with a warning.
func TestProfile_RemovedNetworkLoggingRejected(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "profiles", "netlog")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "config.toml"),
		[]byte("[network]\nmode = \"open\"\n\n[network.logging]\nenabled = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := loadProfileDirectories(GetDefaultConfig(), dir, true)
	if err == nil || !strings.Contains(err.Error(), "schema validation") || !strings.Contains(err.Error(), "logging") {
		t.Errorf("want schema validation error naming logging, got %v", err)
	}
}

// An unknown mount key fails a profile too, named once: the mount decoder
// rejects it while parsing, before schema validation runs.
func TestProfile_UnknownMountKeyRejected(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "profiles", "mounttypo")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(profileDir, "config.toml")
	if err := os.WriteFile(path,
		[]byte("[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := loadProfileDirectories(GetDefaultConfig(), dir, true)
	if err == nil || !strings.Contains(err.Error(), "unknown key(s): mounts.readonlye") {
		t.Fatalf("want unknown-key error naming mounts.readonlye, got %v", err)
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("error does not name the file: %v", err)
	}
	if n := strings.Count(err.Error(), "readonlye"); n != 1 {
		t.Errorf("key reported %d times, want once: %v", n, err)
	}
}
