package config

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	coischema "github.com/coipond/coi/schema"
)

func TestDeleteProtection_DefaultsOff(t *testing.T) {
	cfg := GetDefaultConfig()
	if cfg.Container.IsDeleteProtectionEnabled() {
		t.Error("delete_protection should default to off")
	}
	if cfg.Container.Persistent != nil {
		t.Error("the embedded default must leave persistent unset")
	}
}

func TestDeleteProtection_ParsesFromTOML(t *testing.T) {
	var c Config
	if _, err := toml.Decode("[container]\ndelete_protection = true\n", &c); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !c.Container.IsDeleteProtectionEnabled() {
		t.Error("delete_protection = true not parsed")
	}
}

func TestDeleteProtection_ImpliesPersistent(t *testing.T) {
	on, off := true, false
	if !(&ContainerConfig{DeleteProtection: &on}).IsPersistentEnabled() {
		t.Error("delete_protection = true with persistent unset must imply persistent")
	}
	if (&ContainerConfig{DeleteProtection: &on, Persistent: &off}).IsPersistentEnabled() {
		t.Error("an explicit persistent = false must win over the implication")
	}
	if (&ContainerConfig{}).IsPersistentEnabled() {
		t.Error("persistent unset without delete_protection stays false")
	}
}

func TestValidateDeleteProtection(t *testing.T) {
	on, off := true, false
	if err := validateDeleteProtection(&ContainerConfig{DeleteProtection: &on, Persistent: &off}); err == nil {
		t.Error("delete_protection = true with explicit persistent = false must be refused")
	}
	if err := validateDeleteProtection(&ContainerConfig{DeleteProtection: &on}); err != nil {
		t.Errorf("delete_protection = true with persistent unset must be accepted: %v", err)
	}
	if err := validateDeleteProtection(&ContainerConfig{DeleteProtection: &on, Persistent: &on}); err != nil {
		t.Errorf("delete_protection = true with persistent = true must be accepted: %v", err)
	}
	if err := validateDeleteProtection(&ContainerConfig{Persistent: &off}); err != nil {
		t.Errorf("persistent = false without delete_protection must be accepted: %v", err)
	}
}

func TestDeleteProtection_ProfileSchemaAccepts(t *testing.T) {
	if err := coischema.ValidateProfileMap(map[string]any{
		"container": map[string]any{"delete_protection": true},
	}); err != nil {
		t.Errorf("profile with delete_protection rejected: %v", err)
	}
}

// ApplyProfile must validate the MERGED [container]: each source alone can
// be valid while the combination is not.
func TestApplyProfile_ValidatesEffectiveContainer(t *testing.T) {
	on, off := true, false

	// The profile itself carries the contradiction.
	cfg := GetDefaultConfig()
	cfg.Profiles["bad"] = ProfileConfig{Container: ContainerConfig{DeleteProtection: &on, Persistent: &off}}
	if err := cfg.ApplyProfile("bad"); err == nil {
		t.Error("profile with delete_protection = true and persistent = false must be refused on apply")
	}

	// The contradiction appears only after the merge: base persistent =
	// false, profile delete_protection = true.
	cfg = GetDefaultConfig()
	cfg.Container.Persistent = &off
	cfg.Profiles["dp"] = ProfileConfig{Container: ContainerConfig{DeleteProtection: &on}}
	if err := cfg.ApplyProfile("dp"); err == nil {
		t.Error("delete_protection from a profile over an explicit persistent = false must be refused")
	}

	// delete_protection alone implies persistent and applies cleanly.
	cfg = GetDefaultConfig()
	cfg.Profiles["dp"] = ProfileConfig{Container: ContainerConfig{DeleteProtection: &on}}
	if err := cfg.ApplyProfile("dp"); err != nil {
		t.Errorf("profile with delete_protection and persistent unset must apply: %v", err)
	}
	if !cfg.Container.IsPersistentEnabled() {
		t.Error("the applied profile must imply persistent")
	}
}

// The Load-time call of validateDeleteProtection on the merged top-level
// config. LoadOnDemand matters most: its profiles are not read yet, so the
// profile loop cannot catch what the top-level check must catch.
func TestLoad_RejectsDeleteProtectionWithPersistentFalse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte("[container]\ndelete_protection = true\npersistent = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COI_CONFIG", path)
	t.Setenv("HOME", t.TempDir())
	for name, load := range map[string]func() (*Config, error){
		"Load":         Load,
		"LoadOnDemand": LoadOnDemand,
	} {
		if _, err := load(); err == nil {
			t.Errorf("%s must refuse delete_protection = true with persistent = false", name)
		} else if !strings.Contains(err.Error(), "delete_protection needs persistent") {
			t.Errorf("%s err = %v, want the delete_protection/persistent refusal", name, err)
		} else if strings.Contains(err.Error(), "profile") {
			// The top-level check must fire first: without it the refusal
			// still lands (the built-in default profile mirrors [container]),
			// but it blames a profile the user never wrote.
			t.Errorf("%s err = %v, want the top-level refusal, not one attributed to a profile", name, err)
		}
	}
}

// Merge must carry the pointer: without it the setting reaches no config.
func TestMerge_PropagatesDeleteProtection(t *testing.T) {
	on := true
	dst := GetDefaultConfig()
	var src Config
	src.Container.DeleteProtection = &on
	dst.Merge(&src)
	if !dst.Container.IsDeleteProtectionEnabled() {
		t.Error("Merge must propagate [container] delete_protection")
	}
}

// A project config turning delete protection on is honored but announced
// (it is untrusted scope).
func TestOverlayProjectConfig_DeleteProtectionNote(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".coi", "config.toml"), []byte("[container]\ndelete_protection = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	cfg := GetDefaultConfig()
	overlayErr := cfg.OverlayProjectConfig(ws)
	os.Stderr = stderr
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if overlayErr != nil {
		t.Fatalf("OverlayProjectConfig = %v", overlayErr)
	}
	if !strings.Contains(string(out), "enables delete protection") {
		t.Errorf("stderr = %q, want the project-scope delete-protection note", out)
	}
	if !cfg.Container.IsDeleteProtectionEnabled() {
		t.Error("the project delete_protection must be honored (it strengthens)")
	}
}
