package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A project profile named like a built-in fails every load that lists
// profiles, and the error names its file.
func TestLoad_ProjectProfileWithBuiltinNameFails(t *testing.T) {
	for name := range builtinProfiles {
		t.Run(name, func(t *testing.T) {
			onDemandHome(t)
			cwd, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			path := writeTestProfile(t, filepath.Join(cwd, ".coi"), name,
				"[network]\nmode = \"restricted\"\n")

			for loadName, load := range map[string]func() (*Config, error){"Load": Load, "LoadOnDemand": LoadOnDemand} {
				cfg, err := load()
				if err == nil {
					t.Fatalf("%s() = %+v, want an error", loadName, cfg.Profiles[name])
				}
				if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "built-in profile") {
					t.Errorf("%s(): unexpected error: %v", loadName, err)
				}
				var cfgErr *ConfigError
				if !errors.As(err, &cfgErr) {
					t.Errorf("%s(): want a *ConfigError, got %T", loadName, err)
				}
			}
		})
	}
}

// The check stats only a config.toml in a built-in-named project directory:
// such a directory without one is no profile.
func TestLoad_ProjectBuiltinNameDirWithoutConfig(t *testing.T) {
	onDemandHome(t)
	if err := os.MkdirAll(filepath.Join(".coi", "profiles", "hardened"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if got := cfg.Profiles["hardened"]; got.Source != synthesizeHardenedProfile().Source {
		t.Errorf("hardened source = %q, want the built-in", got.Source)
	}
}

// A user profile still replaces a built-in.
func TestLoad_UserProfileWithBuiltinNameReplacesIt(t *testing.T) {
	coiDir := onDemandHome(t)
	path := writeTestProfile(t, coiDir, "hardened", "[container]\nimage = \"user-hardened\"\n")

	cfg, err := LoadOnDemand()
	if err != nil {
		t.Fatalf("LoadOnDemand(): %v", err)
	}
	p := cfg.GetProfile("hardened")
	if p == nil || p.Source != path || p.Container.Image != "user-hardened" {
		t.Errorf("hardened = %+v, want the user profile at %s", p, path)
	}
}
