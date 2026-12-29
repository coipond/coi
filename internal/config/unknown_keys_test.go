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
		// subtree from Undecoded; the decoder collects the typos and the
		// loader reports them with the rest, in file order of the others.
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n":                                                                    "mounts.readonlye",
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\n[[mounts]]\nhost = \"/h2\"\nshiftt = true\n":                                           "mounts.shiftt",
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\nshiftt = true\n":                                                     "mounts.readonlye, mounts.shiftt",
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n[[mounts]]\nhost = \"/h2\"\ncontainer = \"/c2\"\nshiftt = true\n":    "mounts.readonlye, mounts.shiftt",
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n[[mounts]]\nhost = \"/h2\"\ncontainer = \"/c2\"\nreadonlye = true\n": "mounts.readonlye",
		"[[mounts.default]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n":                                                            "mounts.default.readonlye",
		"[mounts]\ndefault = [{ host = \"/h\", container = \"/c\", shiftt = true }]\n":                                                         "mounts.default.shiftt",
		"mounts = [{ host = \"/h\", container = \"/c\", readonlye = true }]\n":                                                                 "mounts.readonlye",
		"[mounts]\ndefault = []\nreadonlye = true\n":                                                                                           "mounts.readonlye",
		"[mounts]\nreadonlye = true\n":                            "mounts.readonlye",
		"[[mounts.defualt]]\nhost = \"/h\"\ncontainer = \"/c\"\n": "mounts.defualt",
		// a mount typo is reported together with the unknown keys of other
		// sections, and never hides them
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n[tool]\nnamee = \"x\"\n": "tool.namee, mounts.readonlye",
		// a typo'd section next to mounts is still named (the skip is exact)
		"[mountss]\nx = 1\n": "mountss",
		// a valid inline mount array must not stop the scan for other typos
		"mounts = [{ host = \"/h\", container = \"/c\" }]\n[tool]\nnamee = \"x\"\n": "tool.namee",
	}
	for body, want := range cases {
		err := loadTestConfigFile(t, body)
		// exact match: an error raised inside UnmarshalTOML would carry a
		// "toml: line N" prefix and name only the first bad table.
		if err == nil || err.Error() != "unknown key(s): "+want {
			t.Errorf("%q: want unknown-key error naming %q, got %v", body, want, err)
		}
	}
}

// The pre-0.8.0 migration help must win over the unknown-key report: the
// deprecated-field check runs first in loadConfigFileScoped, so the user
// learns how to move the old layout instead of only being told about a
// typo. Reporting the mount keys first would hide this help.
func TestConfigFile_DeprecatedLayoutBeatsMountTypo(t *testing.T) {
	err := loadTestConfigFile(t, "[defaults]\nimage = \"img\"\n\n"+
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n")
	if err == nil {
		t.Fatal("want the migration error, got nil")
	}
	for _, want := range []string{"[defaults] image", "no longer supported in 0.8.0", "[container]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not contain %q: %v", want, err)
		}
	}
}

func TestConfigFile_KnownKeysAccepted(t *testing.T) {
	for _, body := range []string{
		"[shell.tmux]\nenabled = false\nright_click_menu = true\n",
		"[prompts]\ninline = \"do the thing\"\ntriage = { file = \"prompts/triage.md\" }\n",
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonly = true\nshift = false\n",
		"[mounts]\ndefault = [{ host = \"/h\", container = \"/c\", readonly = false, shift = true }]\n",
		"[mounts]\n",
		"mounts = [{ host = \"/h\", container = \"/c\" }]\n",
		// BurntSushi matches the section name case-insensitively
		"[Mounts]\ndefault = [{ host = \"/h\", container = \"/c\" }]\n",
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

// Unknown mount keys in a profile keep the schema validation report: every
// problem is named with its entry path, not just the first. The mount
// decoder leaves them to the schema instead of aborting the parse.
func TestProfile_UnknownMountKeysRejected(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "profiles", "mounttypo")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(profileDir, "config.toml")
	body := "[[mounts.default]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n" +
		"[[mounts.default]]\nhost = \"/h2\"\ncontainer = \"/c2\"\nshiftt = true\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	err := loadProfileDirectories(GetDefaultConfig(), dir, true)
	if err == nil || !strings.Contains(err.Error(), "schema validation") {
		t.Fatalf("want schema validation error, got %v", err)
	}
	for _, want := range []string{"readonlye", "shiftt", path} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %q: %v", want, err)
		}
	}
}
