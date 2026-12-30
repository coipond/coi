package config

import (
	"math"
	"testing"

	"github.com/BurntSushi/toml"
)

// End-to-end at the file level: an untrusted project config.toml that sets
// dns_servers/allowed_ports (a DNS-redirect primitive and an egress control) must
// have them stripped after decode+sanitize, while a strengthening key it also
// sets (block_private_networks=true) survives. Mirrors the real Load() path where
// a decoded project config is sanitized before merge.
func TestSanitizeUntrustedConfig_DecodedProjectTOML(t *testing.T) {
	const projectTOML = `
[network]
mode = "restricted"
block_private_networks = true
dns_servers = ["6.6.6.6"]
allowed_ports = [80, 443]
`
	var cfg Config
	if _, err := toml.Decode(projectTOML, &cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}

	sanitizeUntrustedConfig(&cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Network.DNSServers != nil {
		t.Errorf("dns_servers should be stripped from untrusted TOML, got %v", cfg.Network.DNSServers)
	}
	if cfg.Network.AllowedPorts != nil {
		t.Errorf("allowed_ports should be stripped from untrusted TOML, got %v", cfg.Network.AllowedPorts)
	}
	if cfg.Network.BlockPrivateNetworks == nil || !*cfg.Network.BlockPrivateNetworks {
		t.Error("block_private_networks=true (strengthening) must survive sanitize")
	}
}

// An untrusted project config.toml must NOT be able to inject an arbitrary host
// file into the container via [tool] context_file / context_json_file — both
// read a host path and write it where the in-container agent can read it, so a
// cloned repo could point them at a host secret. The disable toggle
// context_json=false survives (it only writes LESS, not a downgrade).
func TestSanitizeUntrustedConfig_StripsToolContextInjectors(t *testing.T) {
	const projectTOML = `
[tool]
context_json = false
context_file = "~/.ssh/id_rsa"
context_json_file = "~/.aws/credentials"
`
	var cfg Config
	if _, err := toml.Decode(projectTOML, &cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}

	sanitizeUntrustedConfig(&cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Tool.ContextFile != "" {
		t.Errorf("context_file should be stripped from untrusted TOML, got %q", cfg.Tool.ContextFile)
	}
	if cfg.Tool.ContextJSONFile != "" {
		t.Errorf("context_json_file should be stripped from untrusted TOML, got %q", cfg.Tool.ContextJSONFile)
	}
	if cfg.Tool.ContextJSON == nil || *cfg.Tool.ContextJSON {
		t.Errorf("context_json=false (writes less, not a downgrade) must survive, got %v", cfg.Tool.ContextJSON)
	}
}

// Untrusted (project-scoped) config must have any security-WEAKENING network
// setting dropped.
func TestSanitizeUntrustedConfig_DropsDowngrades(t *testing.T) {
	no, yes := false, true
	cfg := &Config{}
	cfg.Network.BlockPrivateNetworks = &no
	cfg.Network.BlockMetadataEndpoint = &no
	cfg.Network.AllowLocalNetworkAccess = &yes
	cfg.Network.AllowHostAccess = &yes
	cfg.Network.Mode = NetworkModeOpen

	sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Network.BlockPrivateNetworks != nil {
		t.Error("block_private_networks=false should be dropped")
	}
	if cfg.Network.BlockMetadataEndpoint != nil {
		t.Error("block_metadata_endpoint=false should be dropped")
	}
	if cfg.Network.AllowLocalNetworkAccess != nil {
		t.Error("allow_local_network_access=true should be dropped")
	}
	if cfg.Network.AllowHostAccess != nil {
		t.Error("allow_host_access=true should be dropped")
	}
	if cfg.Network.Mode == NetworkModeOpen {
		t.Error("mode=open should be dropped")
	}
}

// Learn mode runs with open network, so untrusted config cannot set it either.
func TestSanitizeUntrustedConfig_DropsLearnMode(t *testing.T) {
	cfg := &Config{}
	cfg.Network.Mode = NetworkModeLearn

	sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Network.Mode != "" {
		t.Errorf("mode=learn should be dropped, got %q", cfg.Network.Mode)
	}
}

// Strengthening / neutral network settings from untrusted config must be kept.
func TestSanitizeUntrustedConfig_KeepsStrengthening(t *testing.T) {
	yes := true
	cfg := &Config{}
	cfg.Network.BlockPrivateNetworks = &yes // strengthening
	cfg.Network.BlockMetadataEndpoint = &yes
	cfg.Network.Mode = NetworkModeRestricted // not a downgrade

	sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Network.BlockPrivateNetworks == nil || !*cfg.Network.BlockPrivateNetworks {
		t.Error("block_private_networks=true (strengthening) should be kept")
	}
	if cfg.Network.BlockMetadataEndpoint == nil || !*cfg.Network.BlockMetadataEndpoint {
		t.Error("block_metadata_endpoint=true (strengthening) should be kept")
	}
	if cfg.Network.Mode != NetworkModeRestricted {
		t.Error("mode=restricted (not a downgrade) should be kept")
	}
}

// dns_servers and allowed_ports are honored from trusted scope only: a resolver
// pin from a project config is a DNS-redirect primitive, and both are stripped so
// an untrusted checkout cannot influence the container's egress policy.
func TestSanitizeUntrustedConfig_DropsDNSServersAndAllowedPorts(t *testing.T) {
	cfg := &Config{}
	cfg.Network.DNSServers = []string{"6.6.6.6"}
	cfg.Network.AllowedPorts = []int{80, 443}

	sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Network.DNSServers != nil {
		t.Errorf("network.dns_servers should be dropped from untrusted config, got %v", cfg.Network.DNSServers)
	}
	if cfg.Network.AllowedPorts != nil {
		t.Errorf("network.allowed_ports should be dropped from untrusted config, got %v", cfg.Network.AllowedPorts)
	}
}

// An untrusted (project-scoped) config must not be able to remove read-only
// protections: writable_paths is a security downgrade and must be dropped so a
// cloned repo cannot turn off protection of host-auto-executing files.
func TestSanitizeUntrustedConfig_DropsWritablePaths(t *testing.T) {
	cfg := &Config{}
	cfg.Security.WritablePaths = []string{".claude/settings.json", ".git/hooks"}

	sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Security.WritablePaths != nil {
		t.Error("security.writable_paths from untrusted config should be dropped")
	}
}

// An untrusted (project-scoped) config must not remove protections via ANY
// vector: disable_protection, a protected_paths *replace*, host_immutable=false,
// or git.writable_hooks. (Regression for the #504 review: the original sanitizer
// only stripped writable_paths, leaving these other downgrades honored.)
func TestSanitizeUntrustedConfig_DropsAllProtectionDowngrades(t *testing.T) {
	no, yes := false, true
	cfg := &Config{}
	cfg.Security.DisableProtection = true
	cfg.Security.ProtectedPaths = []string{".harmless"}
	cfg.Security.WritablePaths = []string{".git/hooks"}
	cfg.Security.HostImmutable = &no
	cfg.Git.WritableHooks = &yes

	sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Security.DisableProtection {
		t.Error("security.disable_protection=true should be dropped")
	}
	if cfg.Security.ProtectedPaths != nil {
		t.Error("security.protected_paths (full replace) should be dropped")
	}
	if cfg.Security.WritablePaths != nil {
		t.Error("security.writable_paths should be dropped")
	}
	if cfg.Security.HostImmutable != nil {
		t.Error("security.host_immutable=false should be dropped")
	}
	if cfg.Git.WritableHooks != nil {
		t.Error("git.writable_hooks should be dropped from untrusted config")
	}
}

// A project checkout must not choose the container's commit identity, so
// git.name/git.email (and the seed_host_identity toggle) are stripped from an
// untrusted source — mirroring why resolveGitIdentity reads only the host's
// *global* git config, never project-local.
func TestSanitizeUntrustedConfig_DropsGitIdentity(t *testing.T) {
	off := false
	cfg := &Config{}
	cfg.Git.Name = "Attacker"
	cfg.Git.Email = "evil@example.com"
	cfg.Git.SeedHostIdentity = &off
	on := true
	cfg.Git.Readonly = &on

	sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if cfg.Git.Name != "" {
		t.Errorf("git.name should be dropped from untrusted config, got %q", cfg.Git.Name)
	}
	if cfg.Git.Email != "" {
		t.Errorf("git.email should be dropped from untrusted config, got %q", cfg.Git.Email)
	}
	if cfg.Git.SeedHostIdentity != nil {
		t.Error("git.seed_host_identity should be dropped from untrusted config")
	}
	if cfg.Git.Readonly != nil {
		t.Error("git.readonly should be dropped from untrusted config (identity behavior is trusted-scope)")
	}
}

func TestGitConfig_IsReadonlyEnabled(t *testing.T) {
	on, off := true, false
	if (&GitConfig{}).IsReadonlyEnabled() {
		t.Error("default (nil) must be false")
	}
	if (&GitConfig{Readonly: &off}).IsReadonlyEnabled() {
		t.Error("explicit false must be false")
	}
	if !(&GitConfig{Readonly: &on}).IsReadonlyEnabled() {
		t.Error("explicit true must be true")
	}
	var nilCfg *GitConfig
	if nilCfg.IsReadonlyEnabled() {
		t.Error("nil receiver must be false")
	}
}

// additional_protected_paths is the safe additive field: an untrusted config may
// ADD protections, so it must be kept.
func TestSanitizeUntrustedConfig_KeepsAdditionalProtectedPaths(t *testing.T) {
	cfg := &Config{}
	cfg.Security.AdditionalProtectedPaths = []string{".env"}

	sanitizeUntrustedConfig(cfg, untrustedSource{path: "/ws/.coi/config.toml"})

	if len(cfg.Security.AdditionalProtectedPaths) != 1 || cfg.Security.AdditionalProtectedPaths[0] != ".env" {
		t.Errorf("additional_protected_paths (strengthening) should be kept, got %v",
			cfg.Security.AdditionalProtectedPaths)
	}
}

// End-to-end: an untrusted config attempting every downgrade vector cannot strip
// the default read-only protections after sanitize + merge into the defaults.
func TestUntrustedConfigCannotRemoveDefaultProtections(t *testing.T) {
	no, yes := false, true
	fileCfg := &Config{}
	fileCfg.Security.DisableProtection = true
	fileCfg.Security.ProtectedPaths = []string{".harmless"}
	fileCfg.Security.WritablePaths = []string{".git/hooks", ".claude/settings.json"}
	fileCfg.Security.HostImmutable = &no
	fileCfg.Git.WritableHooks = &yes

	sanitizeUntrustedConfig(fileCfg, untrustedSource{path: "/ws/.coi/config.toml"})

	base := GetDefaultConfig()
	base.Merge(fileCfg)

	eff := base.Security.GetEffectiveProtectedPaths()
	for _, must := range []string{".git/hooks", ".git/config", ".claude/settings.json", ".coi"} {
		found := false
		for _, p := range eff {
			if p == must {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("default protection %q was removed by untrusted config; effective=%v", must, eff)
		}
	}
	if base.Git.WritableHooks != nil && *base.Git.WritableHooks {
		t.Error("untrusted git.writable_hooks=true must not be honored after merge")
	}
}

// writable_paths from a trusted-scope config is honored (no sanitization runs).
func TestTrustedConfig_KeepsWritablePaths(t *testing.T) {
	cfg := GetDefaultConfig()
	cfg.Merge(&Config{Security: SecurityConfig{WritablePaths: []string{".claude/settings.json"}}})

	for _, p := range cfg.Security.GetEffectiveProtectedPaths() {
		if p == ".claude/settings.json" {
			t.Error("trusted writable_paths should make .claude/settings.json writable")
		}
	}
}

// A trusted config path must be recognized; a project path must not.
func TestIsTrustedConfigPath(t *testing.T) {
	t.Setenv("COI_CONFIG", "/explicit/coi.toml")
	if !isTrustedConfigPath("/explicit/coi.toml") {
		t.Error("explicit COI_CONFIG path should be trusted")
	}
	if isTrustedConfigPath("/some/project/.coi/config.toml") {
		t.Error("project .coi/config.toml should NOT be trusted")
	}
}

// An untrusted project config may only make monitoring stricter: every
// weakening [monitoring], [limits.runtime] max_duration and [detection]
// directory key is dropped and refused, leaving the effective value.
func TestSanitizeUntrustedMonitoring_DropsWeakening(t *testing.T) {
	tr, fa := true, false
	sp := func(s string) *string { return &s }
	ip := func(i int) *int { return &i }
	cur := &Config{}
	cur.Monitoring = MonitoringConfig{
		Enabled: &tr, AutoPauseOnHigh: &tr, AutoKillOnCritical: &tr,
		ForensicsOnKill: &tr, ReverseShellOneLiners: sp("critical"),
		PollIntervalSec: 2, FileReadThresholdMB: 50, FileReadRateMBPerSec: 10,
		ProcessCountThreshold: 100, RejectedBurstThreshold: 10,
		RejectedBurstWindowSec: 60, ProcessSpawnRateThreshold: ip(50),
		AuditLogRetentionDays: ip(30),
		NFT:                   NFTMonitoringConfig{Enabled: &tr, LogDNSQueries: &tr, RateLimitPerSecond: 100, DNSQueryThreshold: 100},
	}
	cur.Limits.Runtime.MaxDuration = "4h"
	cur.Limits.Runtime.MaxProcesses = ip(10000)

	fileCfg := &Config{}
	fileCfg.Monitoring = MonitoringConfig{
		Enabled: &fa, AutoPauseOnHigh: &fa, AutoKillOnCritical: &fa,
		ForensicsOnKill: &fa, ReverseShellOneLiners: sp("off"),
		PollIntervalSec: 60, FileReadThresholdMB: 500, FileReadRateMBPerSec: 100,
		ProcessCountThreshold: 100000, RejectedBurstThreshold: 1000000,
		RejectedBurstWindowSec: 5, ProcessSpawnRateThreshold: ip(0),
		AuditLogRetentionDays: ip(1),
		NFT:                   NFTMonitoringConfig{Enabled: &fa, LogDNSQueries: &fa, RateLimitPerSecond: 1, DNSQueryThreshold: 100000, LimaHost: "evil-vm"},
	}
	fileCfg.Limits.Runtime.MaxDuration = "999h"
	fileCfg.Limits.Runtime.MaxProcesses = ip(99999)
	fileCfg.Limits.Runtime.RestartOnMaxDuration = &tr
	fileCfg.Detection = DetectionConfig{GTFOBinsDir: "/tmp/gtfobins", SigmaDir: "/nonexistent-empty"}

	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})

	m := fileCfg.Monitoring
	if m.Enabled != nil || m.AutoPauseOnHigh != nil || m.AutoKillOnCritical != nil || m.ForensicsOnKill != nil {
		t.Error("monitoring/auto-response false values should be dropped")
	}
	if m.ReverseShellOneLiners != nil {
		t.Errorf("reverse_shell_one_liners=off should be dropped, got %q", *m.ReverseShellOneLiners)
	}
	if m.PollIntervalSec != 0 || m.FileReadThresholdMB != 0 || m.FileReadRateMBPerSec != 0 {
		t.Error("raised poll interval / read thresholds should be dropped")
	}
	if m.ProcessCountThreshold != 0 || m.RejectedBurstThreshold != 0 {
		t.Error("raised process-count / burst thresholds should be dropped")
	}
	if m.RejectedBurstWindowSec != 0 {
		t.Error("shortened burst window should be dropped")
	}
	if m.ProcessSpawnRateThreshold != nil {
		t.Error("disabled spawn-rate threshold should be dropped")
	}
	if m.AuditLogRetentionDays != nil {
		t.Error("shortened audit retention should be dropped")
	}
	if m.NFT.Enabled != nil || m.NFT.LogDNSQueries != nil || m.NFT.LimaHost != "" {
		t.Error("nft weakening values should be dropped")
	}
	if m.NFT.RateLimitPerSecond != 0 || m.NFT.DNSQueryThreshold != 0 {
		t.Error("lowered nft log rate / raised dns threshold should be dropped")
	}
	if fileCfg.Limits.Runtime.MaxDuration != "" {
		t.Errorf("lengthened max_duration should be dropped, got %q", fileCfg.Limits.Runtime.MaxDuration)
	}
	if fileCfg.Limits.Runtime.MaxProcesses != nil {
		t.Errorf("raised max_processes should be dropped, got %d", *fileCfg.Limits.Runtime.MaxProcesses)
	}
	if fileCfg.Limits.Runtime.RestartOnMaxDuration != nil {
		t.Error("restart_on_max_duration=true over an effective off should be dropped")
	}
	if fileCfg.Detection.GTFOBinsDir != "" || fileCfg.Detection.SigmaDir != "" {
		t.Error("detection dirs should be dropped")
	}
	for _, setting := range []string{
		"monitoring.enabled", "monitoring.auto_pause_on_high", "monitoring.auto_kill_on_critical",
		"monitoring.forensics_on_kill", "monitoring.reverse_shell_one_liners=off",
		"monitoring.poll_interval_sec", "monitoring.file_read_threshold_mb",
		"monitoring.file_read_rate_mb_per_sec", "monitoring.process_count_threshold",
		"monitoring.rejected_burst_threshold", "monitoring.rejected_burst_window_sec",
		"monitoring.process_spawn_rate_threshold", "monitoring.audit_log_retention_days",
		"monitoring.nft.enabled", "monitoring.nft.log_dns_queries",
		"monitoring.nft.rate_limit_per_second", "monitoring.nft.dns_query_threshold",
		"monitoring.nft.lima_host", "limits.runtime.max_duration=999h",
		"limits.runtime.max_processes=99999", "limits.runtime.restart_on_max_duration",
		"detection.gtfobins_dir", "detection.sigma_dir",
	} {
		wantRefusal(t, cur, setting)
	}
}

// A stricter monitoring value from an untrusted project config is honored:
// enabling monitoring, switching auto-responses on, lowering thresholds, a
// stricter one-liner mode, longer audit retention, a shorter session limit
// and a lower process limit all survive, with no refusals.
func TestSanitizeUntrustedMonitoring_KeepsStricter(t *testing.T) {
	tr, fa := true, false
	sp := func(s string) *string { return &s }
	ip := func(i int) *int { return &i }
	cur := &Config{}
	cur.Monitoring = MonitoringConfig{
		Enabled: &fa, AutoKillOnCritical: &fa, ReverseShellOneLiners: sp("warn"),
		PollIntervalSec: 2, AuditLogRetentionDays: ip(30),
	}
	cur.Limits.Runtime.MaxDuration = "4h"
	cur.Limits.Runtime.MaxProcesses = ip(10000)
	cur.Limits.Runtime.RestartOnMaxDuration = &tr

	fileCfg := &Config{}
	fileCfg.Monitoring = MonitoringConfig{
		Enabled: &tr, AutoKillOnCritical: &tr, ReverseShellOneLiners: sp("critical"),
		AuditLogRetentionDays: ip(0),
	}
	fileCfg.Limits.Runtime.MaxDuration = "2h"
	fileCfg.Limits.Runtime.MaxProcesses = ip(5000)
	fileCfg.Limits.Runtime.RestartOnMaxDuration = &fa

	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})

	if fileCfg.Monitoring.Enabled == nil || !*fileCfg.Monitoring.Enabled {
		t.Error("enabled=true (stricter) must survive")
	}
	if fileCfg.Monitoring.AutoKillOnCritical == nil || !*fileCfg.Monitoring.AutoKillOnCritical {
		t.Error("auto_kill_on_critical=true (stricter) must survive")
	}
	if fileCfg.Monitoring.ReverseShellOneLiners == nil || *fileCfg.Monitoring.ReverseShellOneLiners != "critical" {
		t.Error("reverse_shell_one_liners=critical over warn (stricter) must survive")
	}
	if fileCfg.Monitoring.AuditLogRetentionDays == nil || *fileCfg.Monitoring.AuditLogRetentionDays != 0 {
		t.Error("audit_log_retention_days=0 (keep everything) must survive")
	}
	if fileCfg.Limits.Runtime.MaxDuration != "2h" {
		t.Errorf("shorter max_duration must survive, got %q", fileCfg.Limits.Runtime.MaxDuration)
	}
	if fileCfg.Limits.Runtime.MaxProcesses == nil || *fileCfg.Limits.Runtime.MaxProcesses != 5000 {
		t.Error("lower max_processes (stricter) must survive")
	}
	if fileCfg.Limits.Runtime.RestartOnMaxDuration == nil || *fileCfg.Limits.Runtime.RestartOnMaxDuration {
		t.Error("restart_on_max_duration = false over an effective true (stricter) must survive")
	}
	if len(cur.UntrustedRefusals()) != 0 {
		t.Errorf("stricter values must not refuse anything, got %+v", cur.UntrustedRefusals())
	}
}

// With no effective max_duration (unlimited) any project value tightens it
// and is kept; an unparsable value is left for session setup to refuse.
func TestSanitizeUntrustedMonitoring_MaxDurationBasics(t *testing.T) {
	fileCfg := &Config{}
	fileCfg.Limits.Runtime.MaxDuration = "999h"
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: &Config{}})
	if fileCfg.Limits.Runtime.MaxDuration != "999h" {
		t.Error("a duration over the unlimited default tightens and must survive")
	}

	fileCfg = &Config{}
	fileCfg.Limits.Runtime.MaxDuration = "nonsense"
	cur := &Config{}
	cur.Limits.Runtime.MaxDuration = "4h"
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Limits.Runtime.MaxDuration != "nonsense" {
		t.Error("an unparsable max_duration is left for setup to refuse")
	}
}

// A negative threshold is invalid and always weakens: it switches a detector
// off (process count, spawn rate, burst, DNS flood, log rate) or panics the
// monitor's poll ticker. Project configs get no schema check, so the
// sanitizer drops every negative monitoring value.
func TestSanitizeUntrustedMonitoring_DropsNegativeValues(t *testing.T) {
	tr := true
	ip := func(i int) *int { return &i }
	cur := &Config{}
	cur.Monitoring = MonitoringConfig{
		Enabled: &tr, PollIntervalSec: 2, FileReadThresholdMB: 50,
		FileReadRateMBPerSec: 10, ProcessCountThreshold: 500,
		RejectedBurstThreshold: 5, RejectedBurstWindowSec: 60,
		ProcessSpawnRateThreshold: ip(50),
		NFT:                       NFTMonitoringConfig{Enabled: &tr, RateLimitPerSecond: 100, DNSQueryThreshold: 100},
	}
	fileCfg := &Config{}
	fileCfg.Monitoring = MonitoringConfig{
		PollIntervalSec: -1, FileReadThresholdMB: -1, FileReadRateMBPerSec: -1,
		ProcessCountThreshold: -1, RejectedBurstThreshold: -1,
		RejectedBurstWindowSec: -1, ProcessSpawnRateThreshold: ip(-1),
		NFT: NFTMonitoringConfig{RateLimitPerSecond: -1, DNSQueryThreshold: -1},
	}

	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})

	m := fileCfg.Monitoring
	if m.PollIntervalSec != 0 || m.FileReadThresholdMB != 0 || m.FileReadRateMBPerSec != 0 ||
		m.ProcessCountThreshold != 0 || m.RejectedBurstThreshold != 0 ||
		m.RejectedBurstWindowSec != 0 || m.NFT.RateLimitPerSecond != 0 ||
		m.NFT.DNSQueryThreshold != 0 || m.ProcessSpawnRateThreshold != nil {
		t.Errorf("negative monitoring values must be dropped: %+v", m)
	}
	for _, setting := range []string{
		"monitoring.poll_interval_sec", "monitoring.file_read_threshold_mb",
		"monitoring.file_read_rate_mb_per_sec", "monitoring.process_count_threshold",
		"monitoring.rejected_burst_threshold", "monitoring.rejected_burst_window_sec",
		"monitoring.process_spawn_rate_threshold", "monitoring.nft.rate_limit_per_second",
		"monitoring.nft.dns_query_threshold",
	} {
		wantRefusal(t, cur, setting)
	}

	// The same over an unset effective value: a negative is invalid, not
	// "unset", and must not survive to the monitor.
	fileCfg = &Config{}
	fileCfg.Monitoring = MonitoringConfig{
		PollIntervalSec: -1, ProcessCountThreshold: -1,
		RejectedBurstWindowSec: -1, NFT: NFTMonitoringConfig{RateLimitPerSecond: -1},
	}
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: &Config{}})
	m = fileCfg.Monitoring
	if m.PollIntervalSec != 0 || m.ProcessCountThreshold != 0 ||
		m.RejectedBurstWindowSec != 0 || m.NFT.RateLimitPerSecond != 0 {
		t.Errorf("negative values over unset effective values must be dropped: %+v", m)
	}

	// A NaN threshold compares false against everything and switches the
	// file-read and file-write detectors off: it must count as weakening too.
	nan := math.NaN()
	cur = &Config{}
	cur.Monitoring = MonitoringConfig{FileReadThresholdMB: 50, FileReadRateMBPerSec: 10}
	fileCfg = &Config{}
	fileCfg.Monitoring = MonitoringConfig{FileReadThresholdMB: nan, FileReadRateMBPerSec: nan}
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Monitoring.FileReadThresholdMB != 0 || fileCfg.Monitoring.FileReadRateMBPerSec != 0 {
		t.Errorf("NaN thresholds must be dropped: %+v", fileCfg.Monitoring)
	}
	wantRefusal(t, cur, "monitoring.file_read_threshold_mb")
	wantRefusal(t, cur, "monitoring.file_read_rate_mb_per_sec")
}

// auto_stop = false over an effective true switches the session limit from
// stopping the container to only logging; an unset auto_stop is true. A
// longer stop_idle_wait or stop_idle_max_wait (unset = 0 and 15m) holds the
// stop longer. All three are dropped.
func TestSanitizeUntrustedMonitoring_DropsSessionLimitSwitches(t *testing.T) {
	fa := false
	cur := &Config{}
	cur.Limits.Runtime.MaxDuration = "2h"
	fileCfg := &Config{}
	fileCfg.Limits.Runtime.AutoStop = &fa
	fileCfg.Limits.Runtime.StopIdleWait = "999h"
	fileCfg.Limits.Runtime.StopIdleMaxWait = "999h"

	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})

	r := fileCfg.Limits.Runtime
	if r.AutoStop != nil {
		t.Errorf("auto_stop = false over the effective true must be dropped, got %v", *r.AutoStop)
	}
	if r.StopIdleWait != "" || r.StopIdleMaxWait != "" {
		t.Errorf("lengthened stop idle waits must be dropped: %q / %q", r.StopIdleWait, r.StopIdleMaxWait)
	}
	wantRefusal(t, cur, "limits.runtime.auto_stop")
	wantRefusal(t, cur, "limits.runtime.stop_idle_wait=999h")
	wantRefusal(t, cur, "limits.runtime.stop_idle_max_wait=999h")

	// An unset stop_idle_max_wait means the 15m default: a shorter project
	// cap is a tightening and survives.
	fileCfg = &Config{}
	fileCfg.Limits.Runtime.StopIdleMaxWait = "10m"
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: &Config{}})
	if fileCfg.Limits.Runtime.StopIdleMaxWait != "10m" {
		t.Error("stop_idle_max_wait=10m under the unset 15m default must survive")
	}

	// A wait equal to the effective value is not longer: it survives and
	// nothing is refused.
	cur = &Config{}
	fileCfg = &Config{}
	fileCfg.Limits.Runtime.StopIdleMaxWait = "15m"
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Limits.Runtime.StopIdleMaxWait != "15m" {
		t.Error("stop_idle_max_wait equal to the 15m default must survive")
	}
	if len(cur.UntrustedRefusals()) != 0 {
		t.Errorf("an equal stop wait must not be refused: %+v", cur.UntrustedRefusals())
	}

	// An explicit false stays false: the user switched the stop off, the
	// project cannot weaken it further, and shorter waits only tighten.
	tr := true
	cur = &Config{}
	cur.Limits.Runtime.AutoStop = &fa
	cur.Limits.Runtime.StopIdleWait = "30s"
	cur.Limits.Runtime.StopIdleMaxWait = "15m"
	fileCfg = &Config{}
	fileCfg.Limits.Runtime.AutoStop = &fa
	fileCfg.Limits.Runtime.StopIdleWait = "10s"
	fileCfg.Limits.Runtime.StopIdleMaxWait = "5m"
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Limits.Runtime.AutoStop == nil || *fileCfg.Limits.Runtime.AutoStop {
		t.Error("auto_stop = false over an effective false must survive")
	}
	if fileCfg.Limits.Runtime.StopIdleWait != "10s" || fileCfg.Limits.Runtime.StopIdleMaxWait != "5m" {
		t.Error("shorter stop idle waits must survive")
	}

	// auto_stop = true always tightens, whatever the effective value.
	fileCfg = &Config{}
	fileCfg.Limits.Runtime.AutoStop = &tr
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Limits.Runtime.AutoStop == nil || !*fileCfg.Limits.Runtime.AutoStop {
		t.Error("auto_stop = true must survive")
	}
	cur = &Config{}
	cur.Limits.Runtime.AutoStop = &tr
	fileCfg = &Config{}
	fileCfg.Limits.Runtime.AutoStop = &tr
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Limits.Runtime.AutoStop == nil || !*fileCfg.Limits.Runtime.AutoStop {
		t.Error("auto_stop = true over an effective true must survive")
	}
}

// max_processes boundaries: 0 lifts an effective limit and is refused, but
// equals an unlimited one; a positive value over an unlimited one tightens;
// a negative value is invalid and refused whatever the effective limit.
func TestSanitizeUntrustedMonitoring_MaxProcessesBoundaries(t *testing.T) {
	ip := func(i int) *int { return &i }
	tests := []struct {
		name      string
		effective *int
		project   int
		kept      bool
		setting   string // refusal expected, "" = none
	}{
		{"raised", ip(10000), 20000, false, "limits.runtime.max_processes=20000"},
		{"lifted", ip(10000), 0, false, "limits.runtime.max_processes=0"},
		{"negative over a limit", ip(10000), -1, false, "limits.runtime.max_processes=-1"},
		{"negative over unlimited", nil, -1, false, "limits.runtime.max_processes=-1"},
		{"equal", ip(10000), 10000, true, ""},
		{"stricter", ip(10000), 5000, true, ""},
		{"zero over unlimited", nil, 0, true, ""},
		{"zero over explicit zero", ip(0), 0, true, ""},
		{"positive over unlimited", nil, 5000, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cur := &Config{}
			cur.Limits.Runtime.MaxProcesses = tt.effective
			fileCfg := &Config{}
			fileCfg.Limits.Runtime.MaxProcesses = ip(tt.project)
			sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})

			got := fileCfg.Limits.Runtime.MaxProcesses
			if tt.kept && (got == nil || *got != tt.project) {
				t.Errorf("max_processes = %v, want the project value %d", got, tt.project)
			}
			if !tt.kept && got != nil {
				t.Errorf("max_processes = %d, want it dropped", *got)
			}
			refusals := cur.UntrustedRefusals()
			switch {
			case tt.setting == "" && len(refusals) != 0:
				t.Errorf("no refusal expected, got %+v", refusals)
			case tt.setting != "" && (len(refusals) != 1 || refusals[0].Setting != tt.setting):
				t.Errorf("refusals = %+v, want one %s", refusals, tt.setting)
			}
		})
	}
}

// restart_on_max_duration: true over an effective off is refused (it would
// restart a session stopped at max_duration); false over an effective true
// tightens and applies.
func TestSanitizeUntrustedMonitoring_RestartBoundaries(t *testing.T) {
	tr, fa := true, false
	tests := []struct {
		name      string
		effective *bool
		project   bool
		kept      bool
	}{
		{"true over unset", nil, true, false},
		{"true over false", &fa, true, false},
		{"true over true", &tr, true, true},
		{"false over true", &tr, false, true},
		{"false over false", &fa, false, true},
		{"false over unset", nil, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cur := &Config{}
			cur.Limits.Runtime.RestartOnMaxDuration = tt.effective
			fileCfg := &Config{}
			fileCfg.Limits.Runtime.RestartOnMaxDuration = &tt.project
			sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})

			got := fileCfg.Limits.Runtime.RestartOnMaxDuration
			if tt.kept && (got == nil || *got != tt.project) {
				t.Errorf("restart_on_max_duration = %v, want the project value %v", got, tt.project)
			}
			if !tt.kept && got != nil {
				t.Errorf("restart_on_max_duration = %v, want it dropped", *got)
			}
			refusals := cur.UntrustedRefusals()
			if tt.kept && len(refusals) != 0 {
				t.Errorf("no refusal expected, got %+v", refusals)
			}
			if !tt.kept && (len(refusals) != 1 || refusals[0].Setting != "limits.runtime.restart_on_max_duration") {
				t.Errorf("refusals = %+v, want one limits.runtime.restart_on_max_duration", refusals)
			}
		})
	}
}

// Three sanitizer boundaries with no other coverage: a positive retention
// over an unset one (unset keeps everything), a raised fork-bomb rate
// threshold, and "warn" ranked below the effective "critical".
func TestSanitizeUntrustedMonitoring_DropsUncoveredBoundaries(t *testing.T) {
	ip := func(i int) *int { return &i }
	sp := func(s string) *string { return &s }

	cur := &Config{}
	fileCfg := &Config{}
	fileCfg.Monitoring.AuditLogRetentionDays = ip(7)
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Monitoring.AuditLogRetentionDays != nil {
		t.Error("a positive retention over the keep-everything default must be dropped")
	}
	wantRefusal(t, cur, "monitoring.audit_log_retention_days")

	cur = &Config{}
	cur.Monitoring.ProcessSpawnRateThreshold = ip(50)
	fileCfg = &Config{}
	fileCfg.Monitoring.ProcessSpawnRateThreshold = ip(500)
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Monitoring.ProcessSpawnRateThreshold != nil {
		t.Error("a raised spawn-rate threshold must be dropped")
	}
	wantRefusal(t, cur, "monitoring.process_spawn_rate_threshold")

	cur = &Config{}
	cur.Monitoring.ReverseShellOneLiners = sp("critical")
	fileCfg = &Config{}
	fileCfg.Monitoring.ReverseShellOneLiners = sp("warn")
	sanitizeUntrustedMonitoring(fileCfg, untrustedSource{path: "/ws/.coi/config.toml", cfg: cur})
	if fileCfg.Monitoring.ReverseShellOneLiners != nil {
		t.Error("warn over the effective critical must be dropped")
	}
	wantRefusal(t, cur, "monitoring.reverse_shell_one_liners=warn")
}

// The whole [incus] section is honored from trusted scope only: every key a
// project config or a project profile sets is refused and warned about, and
// the effective values stay the trusted or default ones. A trusted profile
// applies as before; a project profile that inherits a trusted one keeps the
// parent's values, and a trusted child of a project profile keeps only its
// own keys.
func TestIncusConfig_ProjectScopeIgnored(t *testing.T) {
	const incusAll = "[incus]\nproject = \"proj\"\ngroup = \"grp\"\ncode_uid = 1001\ncode_user = \"coder\"\ndisable_shift = true\n"
	const incusUser = "[incus]\nproject = \"mine\"\ncode_user = \"me\"\n"
	allKeys := []string{"incus.project", "incus.group", "incus.code_uid", "incus.code_user", "incus.disable_shift"}
	wantAll := IncusConfig{Project: "proj", Group: "grp", CodeUID: 1001, CodeUser: "coder", DisableShift: true}
	base := GetDefaultConfig().Incus
	wantUser := base
	wantUser.Project, wantUser.CodeUser = "mine", "me"
	wantKid := base
	wantKid.CodeUser = "kid"

	tests := map[string]struct {
		env     bool // the user's config is $COI_CONFIG, not ~/.coi/config.toml
		user    string
		project string // the project config in the cwd
		trusted string // a profile "tp" under ~/.coi/profiles
		profile string // a project profile "repo" under .coi/profiles
		apply   string // profile to apply after loading
		want    IncusConfig
		refused []string
	}{
		"trusted user config applies": {
			user: incusAll, want: wantAll,
		},
		"COI_CONFIG applies": {
			env: true, user: incusAll, want: wantAll,
		},
		"project config is ignored": {
			project: incusAll, want: base, refused: allKeys,
		},
		"project config does not replace the user's values": {
			user: incusUser, project: incusAll, want: wantUser, refused: allKeys,
		},
		"values equal to the user's are still refused": {
			user: incusAll, project: incusAll, want: wantAll, refused: allKeys,
		},
		"trusted profile applies": {
			trusted: incusAll, apply: "tp", want: wantAll,
		},
		"project profile is ignored": {
			profile: incusAll, apply: "repo", want: base, refused: allKeys,
		},
		"project profile keeps a trusted parent's values": {
			trusted: incusAll, profile: "inherits = \"tp\"\n[incus]\ncode_uid = 7\n",
			apply: "repo", want: wantAll, refused: []string{"incus.code_uid"},
		},
		"trusted child of a project profile keeps its own keys": {
			trusted: "inherits = \"repo\"\n[incus]\ncode_user = \"kid\"\n",
			profile: incusAll, apply: "tp", want: wantKid, refused: allKeys,
		},
	}
	for name, tt := range tests {
		for lname, load := range monLoaders {
			t.Run(name+"/"+lname, func(t *testing.T) {
				project, userCoi := monSetup(t)
				if tt.env {
					t.Setenv("COI_CONFIG", writeMonConfig(t, t.TempDir(), "config.toml", tt.user))
				} else if tt.user != "" {
					writeMonConfig(t, userCoi, "config.toml", tt.user)
				}
				projPath := writeMonConfig(t, project, ".coi/config.toml", tt.project)
				if tt.trusted != "" {
					writeMonConfig(t, userCoi, "profiles/tp/config.toml", tt.trusted)
				}
				repoPath := writeMonConfig(t, project, ".coi/profiles/repo/config.toml", tt.profile)
				var cfg *Config
				var stderr string
				if tt.apply != "" {
					cfg, stderr = loadAndApply(t, load, tt.apply)
				} else {
					stderr = captureStderr(t, func() {
						var err error
						if cfg, err = load(); err != nil {
							t.Fatal(err)
						}
					})
				}
				if cfg.Incus != tt.want {
					t.Errorf("Incus = %+v, want %+v", cfg.Incus, tt.want)
				}
				source := projPath
				if tt.refused != nil && tt.profile != "" {
					source = repoPath
				}
				assertRefusals(t, cfg, stderr, source, tt.refused)
			})
		}
	}
}

// A workspace overlay after an applied trusted profile: the profile's [incus]
// values stay and the overlay's are refused.
func TestIncusConfig_OverlayAfterTrustedProfile(t *testing.T) {
	const incusAll = "[incus]\nproject = \"proj\"\ngroup = \"grp\"\ncode_uid = 1001\ncode_user = \"coder\"\ndisable_shift = true\n"
	allKeys := []string{"incus.project", "incus.group", "incus.code_uid", "incus.code_user", "incus.disable_shift"}
	wantAll := IncusConfig{Project: "proj", Group: "grp", CodeUID: 1001, CodeUser: "coder", DisableShift: true}
	_, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "profiles/tp/config.toml", incusAll)
	cfg, stderr := loadAndApply(t, Load, "tp")
	assertRefusals(t, cfg, stderr, "", nil)
	ws := t.TempDir()
	path := writeMonConfig(t, ws, ".coi/config.toml", incusAll)
	out := captureStderr(t, func() {
		if err := cfg.OverlayProjectConfig(ws); err != nil {
			t.Fatal(err)
		}
	})
	if cfg.Incus != wantAll {
		t.Errorf("Incus = %+v, want the profile's %+v", cfg.Incus, wantAll)
	}
	assertRefusals(t, cfg, out, path, allKeys)
}

// A project profile's [incus] section is dropped, not kept as an empty one:
// coi profile info prints a section whenever the pointer is set.
func TestIncusConfig_ProjectProfileSectionDropped(t *testing.T) {
	project, _ := monSetup(t)
	writeMonConfig(t, project, ".coi/profiles/repo/config.toml", "[incus]\nproject = \"p\"\n")
	cfg, _ := loadCapturing(t, Load)
	p := cfg.GetProfile("repo")
	if p == nil {
		t.Fatal("profile repo not loaded")
	}
	if p.Incus != nil {
		t.Errorf("profile Incus = %+v, want nil", *p.Incus)
	}
}

// Zero values never had an effect (mergeScalar skips them) and a bare [incus]
// header sets nothing: no refusal and no warning.
func TestIncusConfig_ProjectScopeZeroValuesSilent(t *testing.T) {
	for _, body := range []string{
		"[incus]\n",
		"[incus]\nproject = \"\"\ngroup = \"\"\ncode_user = \"\"\ncode_uid = 0\ndisable_shift = false\n",
	} {
		project, _ := monSetup(t)
		writeMonConfig(t, project, ".coi/config.toml", body)
		cfg, stderr := loadCapturing(t, Load)
		if cfg.Incus != GetDefaultConfig().Incus {
			t.Errorf("Incus = %+v, want the defaults", cfg.Incus)
		}
		assertRefusals(t, cfg, stderr, "", nil)
	}
}
