package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoppedOlderThanDuration(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"", 0, false},
		{"7d", 7 * 24 * time.Hour, false},
		{"36h", 36 * time.Hour, false},
		{"90m", 90 * time.Minute, false},
		{" 1d ", 24 * time.Hour, false},
		{"0", 0, true},
		{"0d", 0, true},
		{"-1d", 0, true},
		{"-2h", 0, true},
		{"1.5d", 0, true},
		{"d", 0, true},
		{"week", 0, true},
		{"106751d", 106751 * 24 * time.Hour, false},
		{"106752d", 0, true},
		{"213504d", 0, true},
		{"999999d", 0, true},
	}
	for _, tt := range tests {
		got, err := CleanConfig{StoppedOlderThan: tt.in}.StoppedOlderThanDuration()
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("StoppedOlderThanDuration(%q) = %v, %v; want %v, error %v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestCleanConfig_ProfileOverridesDefault(t *testing.T) {
	if got := GetDefaultConfig().Clean.StoppedOlderThan; got != "" {
		t.Fatalf("default stopped_older_than = %q, want unset", got)
	}
	newCfg := func() *Config {
		cfg := GetDefaultConfig()
		cfg.Merge(&Config{Clean: CleanConfig{StoppedOlderThan: "7d"}})
		cfg.Profiles = map[string]ProfileConfig{
			"short": {Clean: &CleanConfig{StoppedOlderThan: "12h"}},
			"other": {Container: ContainerConfig{Image: "coi-other"}},
		}
		return cfg
	}

	if got := synthesizeDefaultProfile(newCfg()).Clean.StoppedOlderThan; got != "7d" {
		t.Errorf("default profile stopped_older_than = %q, want the config's 7d", got)
	}

	for profile, want := range map[string]string{"other": "7d", "short": "12h"} {
		cfg := newCfg()
		if err := cfg.ApplyProfile(profile); err != nil {
			t.Fatal(err)
		}
		if cfg.Clean.StoppedOlderThan != want {
			t.Errorf("--profile %s: stopped_older_than = %q, want %q", profile, cfg.Clean.StoppedOlderThan, want)
		}
	}
}

func TestCleanConfig_Inherits(t *testing.T) {
	parent := ProfileConfig{Clean: &CleanConfig{StoppedOlderThan: "7d"}}
	if got := mergeProfiles(parent, ProfileConfig{}).Clean; got == nil || got.StoppedOlderThan != "7d" {
		t.Errorf("child without [clean] = %+v, want the parent's 7d", got)
	}
	child := ProfileConfig{Clean: &CleanConfig{StoppedOlderThan: "1d"}}
	if got := mergeProfiles(parent, child).Clean; got == nil || got.StoppedOlderThan != "1d" {
		t.Errorf("child [clean] = %+v, want 1d", got)
	}
	if parent.Clean.StoppedOlderThan != "7d" {
		t.Errorf("merge changed the parent: %q", parent.Clean.StoppedOlderThan)
	}
}

func TestProfileValidate_StoppedOlderThan(t *testing.T) {
	bad := ProfileConfig{Clean: &CleanConfig{StoppedOlderThan: "soon"}}
	if err := bad.Validate("p"); err == nil {
		t.Error("Validate accepted stopped_older_than = \"soon\"")
	}
	good := ProfileConfig{Clean: &CleanConfig{StoppedOlderThan: "3d"}}
	if err := good.Validate("p"); err != nil {
		t.Errorf("Validate(3d) = %v", err)
	}
}

// A project config or project profile must not change which stopped
// containers coi clean deletes: a shorter value than the user's would delete
// containers the user's own setting keeps.
func TestCleanConfig_UntrustedDropped(t *testing.T) {
	user := filepath.Join(t.TempDir(), "config.toml")
	project := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(user, []byte("[clean]\nstopped_older_than = \"30d\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(project, []byte("[clean]\nstopped_older_than = \"1h\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := GetDefaultConfig()
	if err := loadConfigFileScoped(cfg, user, true); err != nil {
		t.Fatal(err)
	}
	if err := loadConfigFileScoped(cfg, project, false); err != nil {
		t.Fatal(err)
	}
	if cfg.Clean.StoppedOlderThan != "30d" {
		t.Errorf("trusted 30d + project 1h: stopped_older_than = %q, want 30d", cfg.Clean.StoppedOlderThan)
	}
	if r := cfg.UntrustedRefusals(); len(r) != 1 || r[0].Setting != "clean.stopped_older_than" {
		t.Errorf("refusals = %+v, want clean.stopped_older_than", r)
	}

	trusted := GetDefaultConfig()
	if err := loadConfigFileScoped(trusted, project, true); err != nil {
		t.Fatal(err)
	}
	if trusted.Clean.StoppedOlderThan != "1h" {
		t.Errorf("trusted file: stopped_older_than = %q, want 1h", trusted.Clean.StoppedOlderThan)
	}

	for _, isTrusted := range []bool{false, true} {
		root, _ := writeProfile(t, "[clean]\nstopped_older_than = \"1h\"\n")
		pc := GetDefaultConfig()
		if err := loadProfileDirectories(pc, root, isTrusted); err != nil {
			t.Fatal(err)
		}
		p := pc.Profiles["dev"]
		if got := p.Clean != nil && p.Clean.StoppedOlderThan == "1h"; got != isTrusted {
			t.Errorf("trusted=%v: profile [clean] = %+v", isTrusted, p.Clean)
		}
	}
}
