package config

import "testing"

// assertResourceLimits checks the CPU allowance, memory limit and process
// limit of l.
func assertResourceLimits(t *testing.T, l LimitsConfig, allowance, memory string, processes int) {
	t.Helper()
	if l.CPU.Allowance != allowance {
		t.Errorf("cpu allowance = %q, want %q", l.CPU.Allowance, allowance)
	}
	if l.Memory.Limit != memory {
		t.Errorf("memory limit = %q, want %q", l.Memory.Limit, memory)
	}
	assertMaxProcesses(t, l.Runtime.MaxProcesses, processes)
}

func TestDefaultResourceLimits(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", nil)
	assertResourceLimits(t, cfg.Limits, "50%", "80%", 10000)
	if cfg.Limits.Memory.Enforce != "soft" {
		t.Errorf("memory enforce = %q, want soft", cfg.Limits.Memory.Enforce)
	}
	if !cfg.Limits.HasAny() {
		t.Error("HasAny() = false with the default limits")
	}

	def := cfg.GetProfile("default")
	if def == nil || def.Limits == nil {
		t.Fatal("default profile has no limits")
	}
	assertResourceLimits(t, *def.Limits, "50%", "80%", 10000)
}

func TestDefaultResourceLimits_ProfileOverrides(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", map[string]string{
		"big": "[limits.cpu]\nallowance = \"100%\"\n\n[limits.memory]\nlimit = \"16GiB\"\n\n[limits.runtime]\nmax_processes = 50000\n",
	})
	if err := cfg.ApplyProfile("big"); err != nil {
		t.Fatalf("ApplyProfile: %v", err)
	}
	assertResourceLimits(t, cfg.Limits, "100%", "16GiB", 50000)
}

func TestDefaultResourceLimits_ProfileLiftsLimits(t *testing.T) {
	lift := "[limits.cpu]\nallowance = \"100%\"\n\n[limits.memory]\nlimit = \"100%\"\n\n[limits.runtime]\nmax_processes = 0\n"
	cfg := loadWithConfigs(t, "", "", map[string]string{
		"nolimit": lift,
		"child":   "inherits = \"nolimit\"\n",
	})
	assertResourceLimits(t, *cfg.GetProfile("child").Limits, "100%", "100%", 0)
	if err := cfg.ApplyProfile("nolimit"); err != nil {
		t.Fatalf("ApplyProfile: %v", err)
	}
	assertResourceLimits(t, cfg.Limits, "100%", "100%", 0)
}

// A profile that sets other limits keeps the defaults it does not name.
func TestDefaultResourceLimits_ProfileKeepsUnsetDefaults(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", map[string]string{
		"short": "[limits.runtime]\nmax_duration = \"1h\"\n",
	})
	if err := cfg.ApplyProfile("short"); err != nil {
		t.Fatalf("ApplyProfile: %v", err)
	}
	assertResourceLimits(t, cfg.Limits, "50%", "80%", 10000)
}

func TestDefaultResourceLimits_UserConfigOverrides(t *testing.T) {
	cfg := loadWithConfigs(t, "[limits.memory]\nlimit = \"4GiB\"\n\n[limits.runtime]\nmax_processes = 0\n", "", nil)
	assertResourceLimits(t, cfg.Limits, "50%", "4GiB", 0)
}
