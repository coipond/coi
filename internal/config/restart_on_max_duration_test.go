package config

import (
	"testing"

	"github.com/BurntSushi/toml"

	coischema "github.com/coipond/coi/schema"
)

func TestRestartOnMaxDuration_DefaultsOff(t *testing.T) {
	cfg := GetDefaultConfig()
	if cfg.Limits.Runtime.IsRestartOnMaxDurationEnabled() {
		t.Error("restart_on_max_duration should default to off")
	}
}

func TestRestartOnMaxDuration_ParsesFromTOML(t *testing.T) {
	var c Config
	if _, err := toml.Decode("[limits.runtime]\nrestart_on_max_duration = true\n", &c); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !c.Limits.Runtime.IsRestartOnMaxDurationEnabled() {
		t.Error("restart_on_max_duration = true not parsed")
	}
}

func TestRestartOnMaxDuration_ProfileOverridesGlobal(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		name            string
		global, profile *bool
		want            bool
	}{
		{"profile turns it on", nil, &on, true},
		{"profile false overrides global true", &on, &off, false},
		{"profile unset keeps global", &on, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := GetDefaultConfig()
			cfg.Limits.Runtime.RestartOnMaxDuration = tc.global
			cfg.Profiles = map[string]ProfileConfig{
				"p": {Limits: &LimitsConfig{Runtime: RuntimeLimits{RestartOnMaxDuration: tc.profile}}},
			}
			if err := cfg.ApplyProfile("p"); err != nil {
				t.Fatalf("ApplyProfile: %v", err)
			}
			if got := cfg.Limits.Runtime.IsRestartOnMaxDurationEnabled(); got != tc.want {
				t.Errorf("enabled = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRestartOnMaxDuration_ProfileSchemaAccepts(t *testing.T) {
	if err := coischema.ValidateProfileMap(map[string]any{
		"limits": map[string]any{"runtime": map[string]any{"restart_on_max_duration": true}},
	}); err != nil {
		t.Errorf("profile with restart_on_max_duration rejected: %v", err)
	}
}
