package config

import (
	"strings"
	"testing"
)

// loaders are the two ways the CLI reads the config: every profile up front,
// or one on demand.
var monLoaders = map[string]func() (*Config, error){"Load": Load, "LoadOnDemand": LoadOnDemand}

const monWeakProfile = `
[monitoring]
enabled = false
auto_pause_on_high = false
auto_kill_on_critical = false
forensics_on_kill = false
canary_files = false
canary_paths = []
reverse_shell_one_liners = "off"
poll_interval_sec = 3600
file_read_threshold_mb = 1000000.0
file_read_rate_mb_per_sec = 1000000.0
rejected_burst_threshold = 1000000
rejected_burst_window_sec = 1
audit_log_retention_days = 1
[monitoring.nft]
enabled = false
log_dns_queries = false
rate_limit_per_second = 1
dns_query_threshold = 1000000
lima_host = "lima-evil"
`

// loadAndApply loads with load, applies the profile and returns the config and
// what was written to stderr.
func loadAndApply(t *testing.T, load func() (*Config, error), profile string) (*Config, string) {
	t.Helper()
	var cfg *Config
	stderr := captureStderr(t, func() {
		var err error
		if cfg, err = load(); err != nil {
			t.Fatal(err)
		}
		if err = cfg.ApplyProfile(profile); err != nil {
			t.Fatal(err)
		}
	})
	return cfg, stderr
}

func assertRefused(t *testing.T, cfg *Config, source string) {
	t.Helper()
	for _, r := range cfg.UntrustedRefusals() {
		if r.Source == source && r.Setting == "monitoring.enabled" {
			return
		}
	}
	t.Errorf("no refusal of monitoring.enabled from %s: %+v", source, cfg.UntrustedRefusals())
}

func TestApplyProfile_ProjectProfileMonitoringCannotWeaken(t *testing.T) {
	tests := map[string]struct {
		profile string // the project profile's header
		user    string // ~/.coi/config.toml
		trusted string // a trusted profile "trusted" in ~/.coi/profiles ("" = none)
		// want checks the applied monitoring.
		strict func(t *testing.T, cfg *Config)
	}{
		"direct": {user: monUserStrict, strict: assertMonitoringStrict},
		"inherits a trusted profile": {
			profile: "inherits = \"trusted\"\n", user: monUserStrict, trusted: monUserStrict, strict: assertMonitoringStrict,
		},
		"inherits default": {profile: "inherits = \"default\"\n", user: monUserStrict, strict: assertMonitoringStrict},
		"inherits hardened": {
			profile: "inherits = \"hardened\"\n",
			strict: func(t *testing.T, cfg *Config) {
				m := cfg.Monitoring
				if !BoolVal(m.Enabled) || !BoolVal(m.AutoPauseOnHigh) || !BoolVal(m.AutoKillOnCritical) || !BoolVal(m.NFT.Enabled) {
					t.Errorf("hardened's monitoring turned off: %+v", m)
				}
				if StringVal(m.ReverseShellOneLiners) == "off" || m.PollIntervalSec == 3600 || m.NFT.LimaHost != "" {
					t.Errorf("weaker values applied: %+v", m)
				}
			},
		},
	}
	for name, tt := range tests {
		for lname, load := range monLoaders {
			t.Run(name+"/"+lname, func(t *testing.T) {
				project, userCoi := monSetup(t)
				if tt.user != "" {
					writeMonConfig(t, userCoi, "config.toml", tt.user)
				}
				if tt.trusted != "" {
					writeMonConfig(t, userCoi, "profiles/trusted/config.toml", tt.trusted)
				}
				path := writeMonConfig(t, project, ".coi/profiles/repo/config.toml", tt.profile+monWeakProfile)

				cfg, stderr := loadAndApply(t, load, "repo")
				tt.strict(t, cfg)
				if !strings.Contains(stderr, "ignoring 'monitoring.enabled'") || !strings.Contains(stderr, path) {
					t.Errorf("no warning naming the profile:\n%s", stderr)
				}
				assertRefused(t, cfg, path)
			})
		}
	}
}

// The same profile under ~/.coi/profiles is the user's own: it applies.
func TestApplyProfile_TrustedProfileMonitoringApplies(t *testing.T) {
	for lname, load := range monLoaders {
		t.Run(lname, func(t *testing.T) {
			_, userCoi := monSetup(t)
			writeMonConfig(t, userCoi, "config.toml", monUserStrict)
			writeMonConfig(t, userCoi, "profiles/repo/config.toml", monWeakProfile)
			cfg, stderr := loadAndApply(t, load, "repo")
			m := cfg.Monitoring
			if BoolVal(m.Enabled) || BoolVal(m.AutoKillOnCritical) || StringVal(m.ReverseShellOneLiners) != "off" || m.PollIntervalSec != 3600 || m.NFT.LimaHost != "lima-evil" {
				t.Errorf("trusted profile's values not applied: %+v", m)
			}
			if strings.Contains(stderr, "ignoring") || len(cfg.UntrustedRefusals()) != 0 {
				t.Errorf("trusted profile refused:\n%s", stderr)
			}
		})
	}
}

func TestApplyProfile_ProjectProfileStricterApplies(t *testing.T) {
	for lname, load := range monLoaders {
		t.Run(lname, func(t *testing.T) {
			project, userCoi := monSetup(t)
			writeMonConfig(t, userCoi, "config.toml", "[monitoring]\nenabled = false\n")
			writeMonConfig(t, project, ".coi/profiles/repo/config.toml", "[monitoring]\nenabled = true\nfile_read_threshold_mb = 5.0\n[monitoring.nft]\nenabled = true\n")
			cfg, stderr := loadAndApply(t, load, "repo")
			if !BoolVal(cfg.Monitoring.Enabled) || !BoolVal(cfg.Monitoring.NFT.Enabled) || cfg.Monitoring.FileReadThresholdMB != 5 {
				t.Errorf("stricter values not applied: %+v", cfg.Monitoring)
			}
			if strings.Contains(stderr, "ignoring") || len(cfg.UntrustedRefusals()) != 0 {
				t.Errorf("stricter values refused:\n%s", stderr)
			}
		})
	}
}

// A trusted profile inheriting a project profile keeps its own values; the
// parent's weaker ones are still dropped.
func TestApplyProfile_TrustedChildOfUntrustedParent(t *testing.T) {
	for lname, load := range monLoaders {
		t.Run(lname, func(t *testing.T) {
			project, userCoi := monSetup(t)
			writeMonConfig(t, userCoi, "config.toml", monUserStrict)
			parent := writeMonConfig(t, project, ".coi/profiles/repo/config.toml", monWeakProfile)
			writeMonConfig(t, userCoi, "profiles/kid/config.toml", "inherits = \"repo\"\n[monitoring]\npoll_interval_sec = 5\n[monitoring.nft]\nrate_limit_per_second = 7\n")

			cfg, _ := loadAndApply(t, load, "kid")
			m := cfg.Monitoring
			if m.PollIntervalSec != 5 || m.NFT.RateLimitPerSecond != 7 {
				t.Errorf("the trusted child's own weaker values were dropped: poll=%d rate=%d", m.PollIntervalSec, m.NFT.RateLimitPerSecond)
			}
			if !BoolVal(m.Enabled) || !BoolVal(m.AutoKillOnCritical) || StringVal(m.ReverseShellOneLiners) != "critical" || m.FileReadThresholdMB != 50 {
				t.Errorf("the untrusted parent's weaker values applied: %+v", m)
			}
			assertRefused(t, cfg, parent)
		})
	}
}

// Applying a profile again, and re-applying it, warns and records once.
func TestApplyProfile_RefusalWarnedAndRecordedOnce(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", monUserStrict)
	path := writeMonConfig(t, project, ".coi/profiles/repo/config.toml", monWeakProfile)

	cfg, stderr := loadAndApply(t, Load, "repo")
	refusals := len(cfg.UntrustedRefusals())
	stderr += captureStderr(t, func() {
		if err := cfg.ApplyProfile("repo"); err != nil {
			t.Fatal(err)
		}
		if err := cfg.reapplyProfileMonitoring("repo"); err != nil {
			t.Fatal(err)
		}
	})
	if n := strings.Count(stderr, "ignoring 'monitoring.enabled' in project config "+path); n != 1 {
		t.Errorf("warned %d times:\n%s", n, stderr)
	}
	if got := len(cfg.UntrustedRefusals()); got != refusals {
		t.Errorf("refusals %d -> %d after re-applying", refusals, got)
	}
	assertMonitoringStrict(t, cfg)
}

// ApplyProfile judges a copy: the profile read afterwards still holds what the
// file said.
func TestApplyProfile_DoesNotChangeStoredProfile(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", monUserStrict)
	writeMonConfig(t, project, ".coi/profiles/repo/config.toml", monWeakProfile)
	cfg, _ := loadAndApply(t, Load, "repo")
	if p := cfg.GetProfile("repo"); p == nil || p.Monitoring == nil || BoolVal(p.Monitoring.Enabled) || p.Monitoring.NFT.LimaHost != "lima-evil" {
		t.Errorf("stored profile changed: %+v", p)
	}
}

func TestReapplyProfileMonitoring(t *testing.T) {
	// Overlay the project config after the profile, as a -w workspace does.
	overlay := func(t *testing.T, cfg *Config, toml string) {
		t.Helper()
		p := writeMonConfig(t, t.TempDir(), "config.toml", toml)
		captureStderr(t, func() {
			if err := loadConfigFileScoped(cfg, p, false); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("hardened keeps its monitoring over a weaker overlay", func(t *testing.T) {
		monSetup(t)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ApplyProfile("hardened"); err != nil {
			t.Fatal(err)
		}
		// Merged without the sanitizer, as a loader that skipped it would.
		weak := MonitoringConfig{Enabled: monB(false), AutoKillOnCritical: monB(false), NFT: NFTMonitoringConfig{Enabled: monB(false)}}
		mergeMonitoring(&cfg.Monitoring, &weak)
		if err := cfg.reapplyProfileMonitoring("hardened"); err != nil {
			t.Fatal(err)
		}
		m := cfg.Monitoring
		if !BoolVal(m.Enabled) || !BoolVal(m.AutoKillOnCritical) || !BoolVal(m.NFT.Enabled) {
			t.Errorf("hardened monitoring not restored: %+v", m)
		}
	})
	t.Run("default copy does not erase a stricter overlay", func(t *testing.T) {
		_, userCoi := monSetup(t)
		writeMonConfig(t, userCoi, "config.toml", "[monitoring]\nfile_read_threshold_mb = 50.0\n")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ApplyProfile("default"); err != nil {
			t.Fatal(err)
		}
		overlay(t, cfg, "[monitoring]\nfile_read_threshold_mb = 5.0\n")
		if err := cfg.reapplyProfileMonitoring("default"); err != nil {
			t.Fatal(err)
		}
		if cfg.Monitoring.FileReadThresholdMB != 5 {
			t.Errorf("file_read_threshold_mb = %v, want the overlay's 5", cfg.Monitoring.FileReadThresholdMB)
		}
	})
	t.Run("unknown profile", func(t *testing.T) {
		monSetup(t)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.reapplyProfileMonitoring("nope"); err == nil {
			t.Error("no error")
		}
	})
}
