package config

import (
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
