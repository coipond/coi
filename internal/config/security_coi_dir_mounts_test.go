package config

import (
	"strings"
	"testing"
)

// allow_coi_dir_mounts defaults off: a mount source that contains ~/.coi or
// lies in it is refused.
func TestAllowCoiDirMounts_DefaultsOff(t *testing.T) {
	var nilCfg *SecurityConfig
	if nilCfg.IsAllowCoiDirMountsEnabled() {
		t.Error("nil security config must refuse coi-dir mount sources")
	}
	if GetDefaultConfig().Security.IsAllowCoiDirMountsEnabled() {
		t.Error("the default config must refuse coi-dir mount sources")
	}
	yes := true
	if !(&SecurityConfig{AllowCoiDirMounts: &yes}).IsAllowCoiDirMountsEnabled() {
		t.Error("allow_coi_dir_mounts = true must allow coi-dir mount sources")
	}
}

// A later allow_coi_dir_mounts = true wins over an earlier false; an unset
// one changes nothing.
func TestAllowCoiDirMounts_MergePrecedence(t *testing.T) {
	yes, no := true, false
	dst := &SecurityConfig{AllowCoiDirMounts: &no}
	mergeSecurityInto(dst, &SecurityConfig{AllowCoiDirMounts: &yes})
	if !dst.IsAllowCoiDirMountsEnabled() {
		t.Error("a later allow_coi_dir_mounts = true must win")
	}
	mergeSecurityInto(dst, &SecurityConfig{})
	if !dst.IsAllowCoiDirMountsEnabled() {
		t.Error("an unset allow_coi_dir_mounts must not change the merged value")
	}
}

// Untrusted repo config: allow_coi_dir_mounts is trusted scope only, in both
// directions; only true is a weakening and gets the warning.
func TestAllowCoiDirMounts_UntrustedStripped(t *testing.T) {
	for _, tt := range []struct {
		value bool
		warns bool
	}{
		{true, true},
		{false, false},
	} {
		v := tt.value
		cfg := &Config{}
		cfg.Security.AllowCoiDirMounts = &v
		out := captureStderr(t, func() {
			sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cfg})
		})
		if cfg.Security.AllowCoiDirMounts != nil {
			t.Errorf("untrusted allow_coi_dir_mounts = %v must be stripped", v)
		}
		warned := strings.Contains(out, "allow_coi_dir_mounts")
		if warned != tt.warns {
			t.Errorf("allow_coi_dir_mounts = %v: warned = %v, want %v (stderr %q)", v, warned, tt.warns, out)
		}
		_, refused := refusedSettings(t, cfg)["security.allow_coi_dir_mounts"]
		if refused != tt.warns {
			t.Errorf("allow_coi_dir_mounts = %v: refusal recorded = %v, want %v", v, refused, tt.warns)
		}
	}
}

// A project profile is untrusted too: its allow_coi_dir_mounts = true is
// stripped with the same warning, so a cloned repo cannot open its own
// directory to the container.
func TestAllowCoiDirMounts_ProjectProfileStripped(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root, cfgPath := writeProfile(t, "[security]\nallow_coi_dir_mounts = true\n")

	cfg := GetDefaultConfig()
	var loadErr, applyErr error
	out := captureStderr(t, func() {
		loadErr = loadProfileDirectories(cfg, root, false)
		if loadErr == nil {
			applyErr = cfg.ApplyProfile("dev")
		}
	})
	if loadErr != nil || applyErr != nil {
		t.Fatalf("load: %v, apply: %v", loadErr, applyErr)
	}
	if cfg.Security.IsAllowCoiDirMountsEnabled() {
		t.Error("allow_coi_dir_mounts = true from a project profile must not apply")
	}
	if want := "WARNING: ignoring '[security] allow_coi_dir_mounts = true' in project config " + cfgPath; !strings.Contains(out, want) {
		t.Errorf("stderr = %q, want it to contain %q", out, want)
	}
}

// A profile under the user's own ~/.coi/profiles is trusted: the key applies
// through ApplyProfile like every [security] key.
func TestAllowCoiDirMounts_TrustedProfileApplies(t *testing.T) {
	root, _ := writeProfile(t, "[security]\nallow_coi_dir_mounts = true\n")
	cfg := GetDefaultConfig()
	if err := loadProfileDirectories(cfg, root, true); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyProfile("dev"); err != nil {
		t.Fatal(err)
	}
	if !cfg.Security.IsAllowCoiDirMountsEnabled() {
		t.Error("allow_coi_dir_mounts = true from a trusted profile must apply")
	}
}
