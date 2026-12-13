package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// loadWithUserConfig writes ~/.coi/config.toml plus the given profiles and
// returns the loaded config.
func loadWithUserConfig(t testing.TB, userConfig string, profiles map[string]string) *Config {
	t.Helper()
	coiDir := onDemandHome(t)
	if err := os.MkdirAll(coiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if userConfig != "" {
		if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte(userConfig), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range profiles {
		writeTestProfile(t, coiDir, name, content)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A top-level [container] with a full [container.build] to inherit from.
const resolvedTopLevelConfig = `
[container]
storage_pool = "fast"

[container.build]
agents = ["claude", "codex"]
base = "images:ubuntu/24.04/cloud"
compression = "none"
cloud_init = true
`

// A profile without its own [container.build] inherits the top-level agents,
// base, compression and cloud_init — the [container.build] a launch applies.
func TestResolvedContainer_ProfileWithoutBuildInheritsTopLevel(t *testing.T) {
	cfg := loadWithUserConfig(t, resolvedTopLevelConfig, map[string]string{
		"rust": "[network]\nmode = \"restricted\"\n",
	})
	ctr, err := cfg.ResolvedContainer("rust")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ctr.Build.Agents, []string{"claude", "codex"}) {
		t.Errorf("agents = %v, want inherited [claude codex]", ctr.Build.Agents)
	}
	if ctr.Build.Base != "images:ubuntu/24.04/cloud" {
		t.Errorf("base = %q, want inherited", ctr.Build.Base)
	}
	if ctr.Build.Compression != "none" {
		t.Errorf("compression = %q, want inherited none", ctr.Build.Compression)
	}
	if !ctr.Build.IsCloudInitEnabled() {
		t.Error("cloud_init should be inherited as true")
	}
	if ctr.StoragePool != "fast" {
		t.Errorf("storage_pool = %q, want inherited fast", ctr.StoragePool)
	}
}

// A profile's own [container.build] agents win; fields it leaves unset inherit.
func TestResolvedContainer_ProfileBuildOverrides(t *testing.T) {
	cfg := loadWithUserConfig(t, resolvedTopLevelConfig, map[string]string{
		"rust": "[container.build]\nagents = [\"opencode\"]\n",
	})
	ctr, err := cfg.ResolvedContainer("rust")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ctr.Build.Agents, []string{"opencode"}) {
		t.Errorf("agents = %v, want the profile's [opencode]", ctr.Build.Agents)
	}
	if ctr.Build.Base != "images:ubuntu/24.04/cloud" {
		t.Errorf("base = %q, want inherited from top-level", ctr.Build.Base)
	}
}

// ResolvedContainer returns exactly the [container] ApplyProfile would leave.
func TestResolvedContainer_MatchesApplyProfile(t *testing.T) {
	cfg := loadWithUserConfig(t, resolvedTopLevelConfig, map[string]string{
		"rust": "[container]\nstorage_pool = \"rustpool\"\n[container.build]\nagents = [\"opencode\"]\n",
	})
	resolved, err := cfg.ResolvedContainer("rust")
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyProfile("rust"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(resolved, cfg.Container) {
		t.Errorf("ResolvedContainer != ApplyProfile result:\nresolved=%+v\napplied=%+v", resolved, cfg.Container)
	}
}

// ResolvedContainer does not mutate the config it resolves against.
func TestResolvedContainer_LeavesConfigUnchanged(t *testing.T) {
	cfg := loadWithUserConfig(t, resolvedTopLevelConfig, map[string]string{
		"rust": "[container]\nstorage_pool = \"rustpool\"\n[container.build]\nagents = [\"opencode\"]\n",
	})
	if _, err := cfg.ResolvedContainer("rust"); err != nil {
		t.Fatal(err)
	}
	if cfg.Container.StoragePool != "fast" {
		t.Errorf("cfg.Container.StoragePool changed to %q", cfg.Container.StoragePool)
	}
	if !reflect.DeepEqual(cfg.Container.Build.Agents, []string{"claude", "codex"}) {
		t.Errorf("cfg.Container.Build.Agents changed to %v", cfg.Container.Build.Agents)
	}
}

func TestResolvedContainer_UnknownProfile(t *testing.T) {
	cfg := loadWithUserConfig(t, resolvedTopLevelConfig, nil)
	if _, err := cfg.ResolvedContainer("nope"); err == nil {
		t.Fatal("unknown profile must error")
	}
}
