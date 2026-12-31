package config

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func monB(b bool) *bool     { return &b }
func monI(i int) *int       { return &i }
func monS(s string) *string { return &s }
func monStrict() MonitoringConfig {
	return MonitoringConfig{
		Enabled: monB(true), AutoPauseOnHigh: monB(true), AutoKillOnCritical: monB(true), ForensicsOnKill: monB(true), CanaryFiles: monB(true),
		ReverseShellOneLiners: monS("critical"), PollIntervalSec: 2, FileReadThresholdMB: 50, FileReadRateMBPerSec: 10,
		ProcessCountThreshold: 500, ProcessSpawnRateThreshold: monI(100), AuditLogRetentionDays: monI(30),
		RejectedBurstThreshold: 10, RejectedBurstWindowSec: 60,
		NFT: NFTMonitoringConfig{Enabled: monB(true), RateLimitPerSecond: 100, DNSQueryThreshold: 100, LogDNSQueries: monB(true)},
	}
}

// Each weaker value is dropped (and named), each stricter or equal one stays.
func TestSanitizeUntrustedMonitoring(t *testing.T) {
	nan, inf := math.NaN(), math.Inf(1)
	tests := []struct {
		name    string
		base    func() MonitoringConfig
		in      func(*MonitoringConfig)
		dropped string // the settings dropped, comma-joined and sorted; "" = none
		check   func(t *testing.T, m MonitoringConfig)
	}{
		{name: "enabled false over true", in: func(m *MonitoringConfig) { m.Enabled = monB(false) }, dropped: "enabled"},
		{name: "enabled true over false", base: func() MonitoringConfig { return MonitoringConfig{Enabled: monB(false)} }, in: func(m *MonitoringConfig) { m.Enabled = monB(true) }},
		{name: "enabled false over unset", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.Enabled = monB(false) }},
		{name: "pause", in: func(m *MonitoringConfig) { m.AutoPauseOnHigh = monB(false) }, dropped: "auto_pause_on_high"},
		{name: "kill", in: func(m *MonitoringConfig) { m.AutoKillOnCritical = monB(false) }, dropped: "auto_kill_on_critical"},
		{name: "forensics", in: func(m *MonitoringConfig) { m.ForensicsOnKill = monB(false) }, dropped: "forensics_on_kill"},
		{name: "canaries off", in: func(m *MonitoringConfig) { m.CanaryFiles = monB(false) }, dropped: "canary_files"},
		{name: "canaries on over unset base", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.CanaryFiles = monB(true) }},
		{name: "canary paths", in: func(m *MonitoringConfig) { m.CanaryPaths = &[]string{"notes.txt"} }, dropped: "canary_paths"},
		{name: "no canary paths over unset base", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.CanaryPaths = &[]string{} }, dropped: "canary_paths"},
		{name: "nft enabled", in: func(m *MonitoringConfig) { m.NFT.Enabled = monB(false) }, dropped: "nft.enabled"},
		{name: "nft log dns", in: func(m *MonitoringConfig) { m.NFT.LogDNSQueries = monB(false) }, dropped: "nft.log_dns_queries"},
		{name: "one-liners off", in: func(m *MonitoringConfig) { m.ReverseShellOneLiners = monS("off") }, dropped: "reverse_shell_one_liners"},
		{name: "one-liners warn over critical", in: func(m *MonitoringConfig) { m.ReverseShellOneLiners = monS("warn") }, dropped: "reverse_shell_one_liners"},
		{name: "one-liners off over unset base (critical)", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.ReverseShellOneLiners = monS(" OFF ") }, dropped: "reverse_shell_one_liners"},
		{name: "one-liners critical over warn", base: func() MonitoringConfig { return MonitoringConfig{ReverseShellOneLiners: monS("warn")} }, in: func(m *MonitoringConfig) { m.ReverseShellOneLiners = monS("critical") }},
		{name: "one-liners warn over off", base: func() MonitoringConfig { return MonitoringConfig{ReverseShellOneLiners: monS("off")} }, in: func(m *MonitoringConfig) { m.ReverseShellOneLiners = monS("Warn") }},
		{name: "one-liners unknown reads as critical", base: func() MonitoringConfig { return MonitoringConfig{ReverseShellOneLiners: monS("warn")} }, in: func(m *MonitoringConfig) { m.ReverseShellOneLiners = monS("bogus") }},
		{name: "poll higher", in: func(m *MonitoringConfig) { m.PollIntervalSec = 3600 }, dropped: "poll_interval_sec"},
		{name: "poll lower", in: func(m *MonitoringConfig) { m.PollIntervalSec = 1 }, dropped: "poll_interval_sec"},
		{name: "poll equal", in: func(m *MonitoringConfig) { m.PollIntervalSec = 2 }},
		{name: "poll over unset base", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.PollIntervalSec = 5 }},
		{name: "poll negative", in: func(m *MonitoringConfig) { m.PollIntervalSec = -1 }, dropped: "poll_interval_sec"},
		{name: "read threshold higher", in: func(m *MonitoringConfig) { m.FileReadThresholdMB = 1e6 }, dropped: "file_read_threshold_mb"},
		{name: "read threshold lower", in: func(m *MonitoringConfig) { m.FileReadThresholdMB = 5 }},
		{name: "read threshold negative", in: func(m *MonitoringConfig) { m.FileReadThresholdMB = -1 }, dropped: "file_read_threshold_mb"},
		{name: "read threshold NaN", in: func(m *MonitoringConfig) { m.FileReadThresholdMB = nan }, dropped: "file_read_threshold_mb"},
		{name: "read threshold Inf", in: func(m *MonitoringConfig) { m.FileReadThresholdMB = inf }, dropped: "file_read_threshold_mb"},
		{name: "read rate higher", in: func(m *MonitoringConfig) { m.FileReadRateMBPerSec = 1e6 }, dropped: "file_read_rate_mb_per_sec"},
		{name: "read rate lower", in: func(m *MonitoringConfig) { m.FileReadRateMBPerSec = 1 }},
		{name: "read rate NaN", in: func(m *MonitoringConfig) { m.FileReadRateMBPerSec = nan }, dropped: "file_read_rate_mb_per_sec"},
		{name: "read rate negative", in: func(m *MonitoringConfig) { m.FileReadRateMBPerSec = -3 }, dropped: "file_read_rate_mb_per_sec"},
		{name: "read rate over disabled base", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.FileReadRateMBPerSec = 5 }},
		{name: "procs higher", in: func(m *MonitoringConfig) { m.ProcessCountThreshold = 1e6 }, dropped: "process_count_threshold"},
		{name: "procs lower", in: func(m *MonitoringConfig) { m.ProcessCountThreshold = 100 }},
		{name: "procs negative", in: func(m *MonitoringConfig) { m.ProcessCountThreshold = -1 }, dropped: "process_count_threshold"},
		{name: "procs over disabled base", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.ProcessCountThreshold = 1e6 }},
		{name: "spawn rate off", in: func(m *MonitoringConfig) { m.ProcessSpawnRateThreshold = monI(0) }, dropped: "process_spawn_rate_threshold"},
		{name: "spawn rate higher", in: func(m *MonitoringConfig) { m.ProcessSpawnRateThreshold = monI(1000) }, dropped: "process_spawn_rate_threshold"},
		{name: "spawn rate negative", in: func(m *MonitoringConfig) { m.ProcessSpawnRateThreshold = monI(-5) }, dropped: "process_spawn_rate_threshold"},
		{name: "spawn rate lower", in: func(m *MonitoringConfig) { m.ProcessSpawnRateThreshold = monI(10) }},
		{name: "spawn rate over disabled base", base: func() MonitoringConfig { return MonitoringConfig{ProcessSpawnRateThreshold: monI(0)} }, in: func(m *MonitoringConfig) { m.ProcessSpawnRateThreshold = monI(1000) }},
		{name: "spawn rate off over unset base", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.ProcessSpawnRateThreshold = monI(0) }},
		{name: "burst threshold higher", in: func(m *MonitoringConfig) { m.RejectedBurstThreshold = 1e6 }, dropped: "rejected_burst_threshold"},
		{name: "burst threshold lower", in: func(m *MonitoringConfig) { m.RejectedBurstThreshold = 3 }},
		{name: "burst threshold negative", in: func(m *MonitoringConfig) { m.RejectedBurstThreshold = -1 }, dropped: "rejected_burst_threshold"},
		{name: "burst window shorter", in: func(m *MonitoringConfig) { m.RejectedBurstWindowSec = 1 }, dropped: "rejected_burst_window_sec"},
		{name: "burst window longer", in: func(m *MonitoringConfig) { m.RejectedBurstWindowSec = 600 }},
		{name: "burst window negative", in: func(m *MonitoringConfig) { m.RejectedBurstWindowSec = -1 }, dropped: "rejected_burst_window_sec"},
		{name: "nft rate lower", in: func(m *MonitoringConfig) { m.NFT.RateLimitPerSecond = 1 }, dropped: "nft.rate_limit_per_second"},
		{name: "nft rate higher", in: func(m *MonitoringConfig) { m.NFT.RateLimitPerSecond = 1000 }},
		{name: "nft rate negative", in: func(m *MonitoringConfig) { m.NFT.RateLimitPerSecond = -1 }, dropped: "nft.rate_limit_per_second"},
		{name: "nft dns threshold higher", in: func(m *MonitoringConfig) { m.NFT.DNSQueryThreshold = 1e6 }, dropped: "nft.dns_query_threshold"},
		{name: "nft dns threshold lower", in: func(m *MonitoringConfig) { m.NFT.DNSQueryThreshold = 10 }},
		{name: "nft dns threshold negative", in: func(m *MonitoringConfig) { m.NFT.DNSQueryThreshold = -1 }, dropped: "nft.dns_query_threshold"},
		{name: "nft dns threshold over disabled base", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.NFT.DNSQueryThreshold = 1e6 }},
		{name: "retention shorter", in: func(m *MonitoringConfig) { m.AuditLogRetentionDays = monI(1) }, dropped: "audit_log_retention_days"},
		{name: "retention longer", in: func(m *MonitoringConfig) { m.AuditLogRetentionDays = monI(365) }},
		{name: "retention keep everything", in: func(m *MonitoringConfig) { m.AuditLogRetentionDays = monI(0) }},
		{name: "retention positive over keep-everything base", base: func() MonitoringConfig { return MonitoringConfig{AuditLogRetentionDays: monI(0)} }, in: func(m *MonitoringConfig) { m.AuditLogRetentionDays = monI(1) }, dropped: "audit_log_retention_days"},
		{name: "retention positive over unset base", base: func() MonitoringConfig { return MonitoringConfig{} }, in: func(m *MonitoringConfig) { m.AuditLogRetentionDays = monI(1) }, dropped: "audit_log_retention_days"},
		{name: "lima host", in: func(m *MonitoringConfig) { m.NFT.LimaHost = "lima-evil" }, dropped: "nft.lima_host"},
		{name: "everything weaker at once", in: func(m *MonitoringConfig) {
			*m = MonitoringConfig{
				Enabled: monB(false), AutoPauseOnHigh: monB(false), AutoKillOnCritical: monB(false), ForensicsOnKill: monB(false),
				CanaryFiles: monB(false), CanaryPaths: &[]string{},
				ReverseShellOneLiners: monS("off"), PollIntervalSec: 3600, FileReadThresholdMB: 1e6, FileReadRateMBPerSec: 1e6,
				ProcessCountThreshold: 1e6, ProcessSpawnRateThreshold: monI(0), AuditLogRetentionDays: monI(1),
				RejectedBurstThreshold: 1e6, RejectedBurstWindowSec: 1,
				NFT: NFTMonitoringConfig{Enabled: monB(false), RateLimitPerSecond: 1, DNSQueryThreshold: 1e6, LogDNSQueries: monB(false), LimaHost: "x"},
			}
		}, dropped: "audit_log_retention_days,auto_kill_on_critical,auto_pause_on_high,canary_files,canary_paths,enabled,file_read_rate_mb_per_sec,file_read_threshold_mb," +
			"forensics_on_kill,nft.dns_query_threshold,nft.enabled,nft.lima_host,nft.log_dns_queries,nft.rate_limit_per_second,poll_interval_sec," +
			"process_count_threshold,process_spawn_rate_threshold,rejected_burst_threshold,rejected_burst_window_sec,reverse_shell_one_liners"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := monStrict()
			if tt.base != nil {
				base = tt.base()
			}
			var in MonitoringConfig
			tt.in(&in)
			want := in // what stays: the input without the dropped settings
			cfg := &Config{}
			src := untrustedSource{path: "/repo/.coi/config.toml", cfg: cfg}
			stderr := captureStderr(t, func() { sanitizeUntrustedProfileMonitoring(&in, &base, src) })

			var got []string
			for _, r := range cfg.UntrustedRefusals() {
				if r.Source != src.path || !strings.HasPrefix(r.Setting, "monitoring.") || r.Reason == "" {
					t.Errorf("refusal %+v", r)
				}
				// The one-liner refusal names the value too ("reverse_shell_one_liners=off").
				setting, _, _ := strings.Cut(strings.TrimPrefix(r.Setting, "monitoring."), "=")
				got = append(got, setting)
			}
			sort.Strings(got)
			if joined := strings.Join(got, ","); joined != tt.dropped {
				t.Errorf("dropped = %q, want %q", joined, tt.dropped)
			}
			for _, r := range cfg.UntrustedRefusals() {
				s := strings.TrimPrefix(r.Setting, "monitoring.")
				if n := strings.Count(stderr, "ignoring '"+r.Setting+"' in project config "+src.path); n != 1 {
					t.Errorf("warning for %s printed %d times:\n%s", s, n, stderr)
				}
			}
			if tt.dropped == "" {
				if stderr != "" {
					t.Errorf("stderr = %q", stderr)
				}
				if !reflect.DeepEqual(in, want) {
					t.Errorf("a stricter or equal value changed: %+v", in)
				}
				return
			}
			// What is left merged onto the base never reads weaker than the base.
			merged := base
			mergeMonitoring(&merged, &in)
			assertNotWeaker(t, merged, base)
		})
	}
}

// assertNotWeaker checks the safety-relevant fields of m against base.
func assertNotWeaker(t *testing.T, m, base MonitoringConfig) {
	t.Helper()
	for name, p := range map[string][2]*bool{
		"enabled": {m.Enabled, base.Enabled}, "auto_pause_on_high": {m.AutoPauseOnHigh, base.AutoPauseOnHigh},
		"auto_kill_on_critical": {m.AutoKillOnCritical, base.AutoKillOnCritical}, "forensics_on_kill": {m.ForensicsOnKill, base.ForensicsOnKill},
		"nft.enabled": {m.NFT.Enabled, base.NFT.Enabled}, "nft.log_dns_queries": {m.NFT.LogDNSQueries, base.NFT.LogDNSQueries},
	} {
		if BoolVal(p[1]) && !BoolVal(p[0]) {
			t.Errorf("%s turned off", name)
		}
	}
	if oneLinerRank(StringVal(m.ReverseShellOneLiners)) < oneLinerRank(StringVal(base.ReverseShellOneLiners)) {
		t.Errorf("one-liners weaker: %v", StringVal(m.ReverseShellOneLiners))
	}
	if base.PollIntervalSec > 0 && m.PollIntervalSec != base.PollIntervalSec {
		t.Errorf("poll_interval_sec changed to %d, want the base's %d", m.PollIntervalSec, base.PollIntervalSec)
	}
	if m.FileReadThresholdMB > base.FileReadThresholdMB || math.IsNaN(m.FileReadThresholdMB) {
		t.Errorf("file_read_threshold_mb raised to %v", m.FileReadThresholdMB)
	}
	if base.FileReadRateMBPerSec > 0 && !(m.FileReadRateMBPerSec > 0 && m.FileReadRateMBPerSec <= base.FileReadRateMBPerSec) {
		t.Errorf("file_read_rate_mb_per_sec weaker: %v", m.FileReadRateMBPerSec)
	}
	if base.ProcessCountThreshold > 0 && (m.ProcessCountThreshold <= 0 || m.ProcessCountThreshold > base.ProcessCountThreshold) {
		t.Errorf("process_count_threshold weaker: %d", m.ProcessCountThreshold)
	}
	if b := IntVal(base.ProcessSpawnRateThreshold); b > 0 && (IntVal(m.ProcessSpawnRateThreshold) <= 0 || IntVal(m.ProcessSpawnRateThreshold) > b) {
		t.Errorf("process_spawn_rate_threshold weaker: %d", IntVal(m.ProcessSpawnRateThreshold))
	}
	if IntVal(base.AuditLogRetentionDays) <= 0 && IntVal(m.AuditLogRetentionDays) > 0 {
		t.Errorf("retention shortened from keep-everything to %d", IntVal(m.AuditLogRetentionDays))
	}
	if m.NFT.LimaHost != base.NFT.LimaHost {
		t.Errorf("lima_host changed to %q", m.NFT.LimaHost)
	}
}

func TestSanitizeUntrustedMonitoring_NilIsNoop(t *testing.T) {
	sanitizeUntrustedProfileMonitoring(nil, &MonitoringConfig{}, untrustedSource{path: "x"})
	m := MonitoringConfig{Enabled: monB(false)}
	sanitizeUntrustedProfileMonitoring(&m, nil, untrustedSource{path: "x"})
	if m.Enabled == nil {
		t.Error("nil base: nothing to compare against, value dropped")
	}
}

func TestSanitizeUntrustedMonitoring_WarnsAndRecordsOnce(t *testing.T) {
	cfg := &Config{}
	src := untrustedSource{path: "/repo/.coi/config.toml", cfg: cfg}
	base := monStrict()
	stderr := captureStderr(t, func() {
		for range 3 {
			m := MonitoringConfig{Enabled: monB(false)}
			sanitizeUntrustedProfileMonitoring(&m, &base, src)
		}
	})
	if n := strings.Count(stderr, "WARNING"); n != 1 {
		t.Errorf("%d warnings, want 1:\n%s", n, stderr)
	}
	if n := len(cfg.UntrustedRefusals()); n != 1 {
		t.Errorf("%d refusals, want 1", n)
	}
	// Another file for the same setting is its own refusal.
	captureStderr(t, func() {
		m := MonitoringConfig{Enabled: monB(false)}
		sanitizeUntrustedProfileMonitoring(&m, &base, untrustedSource{path: "/other/config.toml", cfg: cfg})
	})
	if n := len(cfg.UntrustedRefusals()); n != 2 {
		t.Errorf("%d refusals, want 2", n)
	}
}

// writeMonConfig writes dir/<rel> and returns its path.
func writeMonConfig(t *testing.T, dir, rel, content string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const monUserStrict = `
[monitoring]
enabled = true
auto_pause_on_high = true
auto_kill_on_critical = true
forensics_on_kill = true
canary_files = true
reverse_shell_one_liners = "critical"
audit_log_retention_days = 30
[monitoring.nft]
enabled = true
log_dns_queries = true
`

const monWeak = `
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
process_count_threshold = 1000000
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

// monSetup sets HOME and cwd to temp dirs and returns the project dir (cwd)
// and ~/.coi.
func monSetup(t *testing.T) (project, userCoi string) {
	t.Helper()
	home, project := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Chdir(project)
	return project, filepath.Join(home, ".coi")
}

func assertMonitoringStrict(t *testing.T, cfg *Config) {
	t.Helper()
	m := cfg.Monitoring
	if !BoolVal(m.Enabled) || !BoolVal(m.AutoPauseOnHigh) || !BoolVal(m.AutoKillOnCritical) || !BoolVal(m.ForensicsOnKill) ||
		!BoolVal(m.CanaryFiles) || !BoolVal(m.NFT.Enabled) || !BoolVal(m.NFT.LogDNSQueries) {
		t.Errorf("a switch was turned off: %+v", m)
	}
	if m.CanaryPaths != nil {
		t.Errorf("canary_paths = %q, want unset", *m.CanaryPaths)
	}
	if got := StringVal(m.ReverseShellOneLiners); got != "critical" {
		t.Errorf("reverse_shell_one_liners = %q", got)
	}
	if m.PollIntervalSec != 2 || m.FileReadThresholdMB != 50 || m.FileReadRateMBPerSec != 10 || m.RejectedBurstThreshold != 10 ||
		m.RejectedBurstWindowSec != 60 || m.NFT.RateLimitPerSecond != 100 || m.NFT.DNSQueryThreshold != 100 ||
		IntVal(m.AuditLogRetentionDays) != 30 || m.NFT.LimaHost != "" {
		t.Errorf("a threshold was weakened: %+v", m)
	}
}

func TestLoad_ProjectMonitoringCannotWeakenUserConfig(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", monUserStrict)
	proj := writeMonConfig(t, project, ".coi/config.toml", monWeak)

	var cfg *Config
	stderr := captureStderr(t, func() {
		var err error
		if cfg, err = Load(); err != nil {
			t.Fatal(err)
		}
	})
	assertMonitoringStrict(t, cfg)
	if cfg.Monitoring.ProcessCountThreshold != 1000000 {
		// The user left it disabled: any threshold is stricter.
		t.Errorf("process_count_threshold = %d, want the project's (stricter than disabled)", cfg.Monitoring.ProcessCountThreshold)
	}
	if !strings.Contains(stderr, "ignoring 'monitoring.enabled' in project config "+proj) {
		t.Errorf("no warning naming the file:\n%s", stderr)
	}
	var enabled bool
	for _, r := range cfg.UntrustedRefusals() {
		if r.Source == proj && r.Setting == "monitoring.enabled" {
			enabled = true
		}
	}
	if !enabled {
		t.Errorf("no refusal of monitoring.enabled: %+v", cfg.UntrustedRefusals())
	}
}

// The same file as the user's own config applies in full.
func TestLoad_WeakMonitoringInUserConfigApplies(t *testing.T) {
	_, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", monWeak)
	var cfg *Config
	stderr := captureStderr(t, func() {
		var err error
		if cfg, err = Load(); err != nil {
			t.Fatal(err)
		}
	})
	m := cfg.Monitoring
	if BoolVal(m.Enabled) || BoolVal(m.AutoKillOnCritical) || StringVal(m.ReverseShellOneLiners) != "off" || m.PollIntervalSec != 3600 ||
		IntVal(m.AuditLogRetentionDays) != 1 || m.NFT.LimaHost != "lima-evil" {
		t.Errorf("user's weaker values not applied: %+v", m)
	}
	if strings.Contains(stderr, "ignoring") || len(cfg.UntrustedRefusals()) != 0 {
		t.Errorf("trusted config refused:\n%s\n%+v", stderr, cfg.UntrustedRefusals())
	}
}

func TestLoad_ProjectMonitoringStricterApplies(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", "[monitoring]\nenabled = false\n")
	writeMonConfig(t, project, ".coi/config.toml", `
[monitoring]
enabled = true
auto_kill_on_critical = true
file_read_threshold_mb = 5.0
audit_log_retention_days = 0
`)
	var cfg *Config
	stderr := captureStderr(t, func() {
		var err error
		if cfg, err = Load(); err != nil {
			t.Fatal(err)
		}
	})
	m := cfg.Monitoring
	if !BoolVal(m.Enabled) || m.FileReadThresholdMB != 5 || IntVal(m.AuditLogRetentionDays) != 0 {
		t.Errorf("stricter project values not applied: %+v", m)
	}
	if strings.Contains(stderr, "ignoring") || len(cfg.UntrustedRefusals()) != 0 {
		t.Errorf("stricter values refused:\n%s", stderr)
	}
}

// A project config cannot change the poll interval: a value different from
// the effective one is ignored with a warning, lower as well as raised;
// the equal value applies silently.
func TestLoad_ProjectMonitoringCannotChangePollInterval(t *testing.T) {
	for _, poll := range []int{1, 60, 2} {
		t.Run(fmt.Sprintf("%ds", poll), func(t *testing.T) {
			project, userCoi := monSetup(t)
			writeMonConfig(t, userCoi, "config.toml", "[monitoring]\npoll_interval_sec = 2\n")
			proj := writeMonConfig(t, project, ".coi/config.toml", fmt.Sprintf("[monitoring]\npoll_interval_sec = %d\n", poll))
			var cfg *Config
			stderr := captureStderr(t, func() {
				var err error
				if cfg, err = Load(); err != nil {
					t.Fatal(err)
				}
			})
			if cfg.Monitoring.PollIntervalSec != 2 {
				t.Errorf("poll_interval_sec = %d, want the user's 2", cfg.Monitoring.PollIntervalSec)
			}
			var refused bool
			for _, r := range cfg.UntrustedRefusals() {
				if r.Source == proj && r.Setting == "monitoring.poll_interval_sec" {
					refused = true
				}
			}
			warned := strings.Contains(stderr, "ignoring 'monitoring.poll_interval_sec' in project config "+proj)
			if poll == 2 {
				if refused || warned {
					t.Errorf("the equal value was refused or warned about:\n%s", stderr)
				}
				return
			}
			if !refused || !warned {
				t.Errorf("poll_interval_sec = %d: refused = %v, warned = %v:\n%s", poll, refused, warned, stderr)
			}
		})
	}
}
