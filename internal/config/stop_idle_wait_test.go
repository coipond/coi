package config

import (
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	coischema "github.com/coipond/coi/schema"
)

func TestStopIdleWaits(t *testing.T) {
	for _, tc := range []struct {
		name          string
		wait, maxWait string
		wantWait      time.Duration
		wantMax       time.Duration
		wantErr       bool
	}{
		{"unset", "", "", 0, DefaultStopIdleMaxWait, false},
		{"zero is off", "0", "", 0, DefaultStopIdleMaxWait, false},
		{"wait with default ceiling", "30s", "", 30 * time.Second, DefaultStopIdleMaxWait, false},
		{"both", "1m", "5m", time.Minute, 5 * time.Minute, false},
		{"bad wait", "soon", "", 0, 0, true},
		{"negative wait", "-1s", "", 0, 0, true},
		{"bad ceiling", "30s", "later", 0, 0, true},
		{"zero ceiling", "30s", "0", 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &RuntimeLimits{StopIdleWait: tc.wait, StopIdleMaxWait: tc.maxWait}
			wait, maxWait, err := r.StopIdleWaits()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if wait != tc.wantWait || maxWait != tc.wantMax {
				t.Errorf("= %s, %s; want %s, %s", wait, maxWait, tc.wantWait, tc.wantMax)
			}
		})
	}
}

func TestStopIdleWait_DefaultsOff(t *testing.T) {
	cfg := GetDefaultConfig()
	wait, maxWait, err := cfg.Limits.Runtime.StopIdleWaits()
	if err != nil || wait != 0 || maxWait != DefaultStopIdleMaxWait {
		t.Errorf("defaults = %s, %s, %v; want off with a %s ceiling", wait, maxWait, err, DefaultStopIdleMaxWait)
	}
}

func TestStopIdleWait_ParsesFromTOML(t *testing.T) {
	var c Config
	if _, err := toml.Decode("[limits.runtime]\nstop_idle_wait = \"30s\"\nstop_idle_max_wait = \"10m\"\n", &c); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if c.Limits.Runtime.StopIdleWait != "30s" || c.Limits.Runtime.StopIdleMaxWait != "10m" {
		t.Errorf("parsed %+v", c.Limits.Runtime)
	}
}

func TestStopIdleWait_ProfileOverridesGlobal(t *testing.T) {
	cfg := GetDefaultConfig()
	cfg.Limits.Runtime.StopIdleWait = "30s"
	cfg.Limits.Runtime.StopIdleMaxWait = "10m"
	cfg.Profiles = map[string]ProfileConfig{
		"p": {Limits: &LimitsConfig{Runtime: RuntimeLimits{StopIdleWait: "1m"}}},
	}
	if err := cfg.ApplyProfile("p"); err != nil {
		t.Fatalf("ApplyProfile: %v", err)
	}
	if cfg.Limits.Runtime.StopIdleWait != "1m" || cfg.Limits.Runtime.StopIdleMaxWait != "10m" {
		t.Errorf("after profile: wait %q max %q; want 1m, 10m", cfg.Limits.Runtime.StopIdleWait, cfg.Limits.Runtime.StopIdleMaxWait)
	}
}

func TestStopIdleWait_ProfileSchemaAccepts(t *testing.T) {
	if err := coischema.ValidateProfileMap(map[string]any{
		"limits": map[string]any{"runtime": map[string]any{"stop_idle_wait": "30s", "stop_idle_max_wait": "15m"}},
	}); err != nil {
		t.Errorf("profile with stop_idle_wait rejected: %v", err)
	}
}
