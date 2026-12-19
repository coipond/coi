package config

import (
	"fmt"
	"math"
	"os"
	"strings"
)

// Defaults the monitor applies to an unset (<= 0) value, by which a base of 0
// is compared.
const (
	monitoringDefaultRejectedBurstThreshold = 10  // monitor.DefaultRejectedBurstThreshold
	monitoringDefaultRejectedBurstWindowSec = 60  // monitor.DefaultRejectedBurstWindowSec
	monitoringDefaultNFTRateLimitPerSecond  = 100 // nftmonitor: addGeneralTrafficRule
)

// oneLinerRank orders reverse_shell_one_liners by strictness the way the
// detector reads it (monitor.Detector.WithReverseShellOneLinerPolicy): "off"
// does not flag, "warn" audits only, anything else - "critical", unset or
// unknown - is critical.
func oneLinerRank(p *string) int {
	if p == nil {
		return 2
	}
	switch strings.ToLower(strings.TrimSpace(*p)) {
	case "off":
		return 0
	case "warn":
		return 1
	default:
		return 2
	}
}

// sanitizeUntrustedMonitoring drops from m every value weaker than base, the
// [monitoring] m is merged onto: a cloned repo (project config or project
// profile) may make security monitoring stricter, never weaker - turning it off,
// its auto-responses off, a threshold up, or a retention down would let the
// repo blind the control that watches its own container. What it drops is
// what the detector reads as weaker, so an unset (0) base compares as the
// monitor treats it. 0 / nil in m is unset and merges as a no-op. nft.lima_host
// is refused outright: it points the nft monitor at another host. Each
// (source, setting) is warned and recorded once. nil is a no-op.
func sanitizeUntrustedMonitoring(m, base *MonitoringConfig, src untrustedSource) {
	if m == nil {
		return
	}
	if base == nil {
		base = &MonitoringConfig{}
	}
	drop := func(setting, why string) {
		if !src.refuseOnce("monitoring."+setting, why) {
			return
		}
		fmt.Fprintf(os.Stderr,
			"WARNING: ignoring 'monitoring.%s' in project config %s; %s. Move it to "+
				"~/.coi/config.toml (or a profile under ~/.coi/profiles) or set "+
				"COI_CONFIG to apply it.\n", setting, src.path, why)
	}
	weakerFlag := func(setting string, v **bool, baseV *bool) {
		if *v != nil && !**v && baseV != nil && *baseV {
			drop(setting, "turning security monitoring off is a security downgrade")
			*v = nil
		}
	}
	weakerFlag("enabled", &m.Enabled, base.Enabled)
	weakerFlag("auto_pause_on_high", &m.AutoPauseOnHigh, base.AutoPauseOnHigh)
	weakerFlag("auto_kill_on_critical", &m.AutoKillOnCritical, base.AutoKillOnCritical)
	weakerFlag("forensics_on_kill", &m.ForensicsOnKill, base.ForensicsOnKill)
	weakerFlag("nft.enabled", &m.NFT.Enabled, base.NFT.Enabled)
	weakerFlag("nft.log_dns_queries", &m.NFT.LogDNSQueries, base.NFT.LogDNSQueries)

	if m.ReverseShellOneLiners != nil && oneLinerRank(m.ReverseShellOneLiners) < oneLinerRank(base.ReverseShellOneLiners) {
		drop("reverse_shell_one_liners", "a weaker reverse-shell one-liner policy is a security downgrade")
		m.ReverseShellOneLiners = nil
	}

	// A threshold: lower is stricter. unset is the base's own 0 or a negative.
	const raised = "a higher threshold makes the monitor miss what it would flag"
	const invalid = "a negative or non-finite value is not a threshold"
	if m.PollIntervalSec < 0 || (m.PollIntervalSec > 0 && base.PollIntervalSec > 0 && m.PollIntervalSec > base.PollIntervalSec) {
		drop("poll_interval_sec", "a longer poll interval makes the monitor miss short-lived activity")
		m.PollIntervalSec = 0
	}
	// 0 reads as "alert on any read": the strictest value.
	if bad := m.FileReadThresholdMB != 0 && (!isFinite(m.FileReadThresholdMB) || m.FileReadThresholdMB < 0); bad {
		drop("file_read_threshold_mb", invalid)
		m.FileReadThresholdMB = 0
	} else if m.FileReadThresholdMB > base.FileReadThresholdMB {
		drop("file_read_threshold_mb", raised)
		m.FileReadThresholdMB = 0
	}
	// 0 disables the rate check: any positive value is stricter than that base.
	if !isFinite(m.FileReadRateMBPerSec) || m.FileReadRateMBPerSec < 0 {
		drop("file_read_rate_mb_per_sec", invalid)
		m.FileReadRateMBPerSec = 0
	} else if base.FileReadRateMBPerSec > 0 && m.FileReadRateMBPerSec > base.FileReadRateMBPerSec {
		drop("file_read_rate_mb_per_sec", raised)
		m.FileReadRateMBPerSec = 0
	}
	// 0 disables the check: any positive value is stricter than that base.
	if m.ProcessCountThreshold < 0 || (base.ProcessCountThreshold > 0 && m.ProcessCountThreshold > base.ProcessCountThreshold) {
		drop("process_count_threshold", raised)
		m.ProcessCountThreshold = 0
	}
	if v := m.ProcessSpawnRateThreshold; v != nil {
		enabled := base.ProcessSpawnRateThreshold != nil && *base.ProcessSpawnRateThreshold > 0
		if *v < 0 || (enabled && (*v == 0 || *v > *base.ProcessSpawnRateThreshold)) {
			drop("process_spawn_rate_threshold", "disabling or raising the fork-rate check makes the monitor miss what it would flag")
			m.ProcessSpawnRateThreshold = nil
		}
	}
	if v := m.AuditLogRetentionDays; v != nil && *v > 0 {
		// base 0 or less keeps everything.
		if b := IntVal(base.AuditLogRetentionDays); b <= 0 || *v < b {
			drop("audit_log_retention_days", "a shorter retention prunes the audit logs of every stopped container with 'coi clean'")
			m.AuditLogRetentionDays = nil
		}
	}
	// <= 0 in the base is the monitor's default.
	if eff := defaultedAt(base.RejectedBurstThreshold, monitoringDefaultRejectedBurstThreshold); m.RejectedBurstThreshold < 0 || m.RejectedBurstThreshold > eff {
		drop("rejected_burst_threshold", raised)
		m.RejectedBurstThreshold = 0
	}
	// A shorter window needs the attempts closer together to count as a burst.
	if eff := defaultedAt(base.RejectedBurstWindowSec, monitoringDefaultRejectedBurstWindowSec); m.RejectedBurstWindowSec < 0 || (m.RejectedBurstWindowSec > 0 && m.RejectedBurstWindowSec < eff) {
		drop("rejected_burst_window_sec", "a shorter window makes a burst of rejected attempts harder to detect")
		m.RejectedBurstWindowSec = 0
	}
	// A lower log rate drops entries the monitor would read.
	if eff := defaultedAt(base.NFT.RateLimitPerSecond, monitoringDefaultNFTRateLimitPerSecond); m.NFT.RateLimitPerSecond < 0 || (m.NFT.RateLimitPerSecond > 0 && m.NFT.RateLimitPerSecond < eff) {
		drop("nft.rate_limit_per_second", "a lower log rate makes the nft monitor miss traffic")
		m.NFT.RateLimitPerSecond = 0
	}
	// 0 disables the check: any positive value is stricter than that base.
	if m.NFT.DNSQueryThreshold < 0 || (base.NFT.DNSQueryThreshold > 0 && m.NFT.DNSQueryThreshold > base.NFT.DNSQueryThreshold) {
		drop("nft.dns_query_threshold", raised)
		m.NFT.DNSQueryThreshold = 0
	}
	if m.NFT.LimaHost != "" {
		drop("nft.lima_host", "it points the nft monitor at another host")
		m.NFT.LimaHost = ""
	}
}

func isFinite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

// defaultedAt is v, or def when v is unset (<= 0).
func defaultedAt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}
