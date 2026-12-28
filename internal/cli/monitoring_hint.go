package cli

import (
	"fmt"
	"os"

	"github.com/coipond/coi/internal/config"
)

// monitoringOffHint returns a one-line note (or "") for a session without
// security monitoring: a warning when canary_files is on, whatever the network
// mode, because no decoy is planted then; else a note that monitoring
// is off while the network mode is restricted, allowlist or none. Monitoring is
// opt-in, so a user who chose an enforcing mode may believe a reverse shell or
// exfiltration attempt would be caught. Not shown in open mode, where coi
// makes no isolation claim.
func monitoringOffHint(cfg *config.Config) string {
	if config.BoolVal(cfg.Monitoring.Enabled) {
		return ""
	}
	if cfg.Monitoring.IsCanaryFilesEnabled() {
		return "Warning: [monitoring] canary_files is on but security monitoring is off: no canary files are planted; set [monitoring] enabled = true in your config"
	}
	if cfg.Network.Mode != config.NetworkModeRestricted && !cfg.Network.Mode.IsAllowlist() {
		return ""
	}
	return "Note: security monitoring is off; set [monitoring] enabled = true in your config to detect reverse shells, exfiltration and C2 traffic"
}

// printMonitoringOffHint writes monitoringOffHint (if any) to stderr. Called
// at the start of the shell and run monitoring phases.
func printMonitoringOffHint(cfg *config.Config) {
	if hint := monitoringOffHint(cfg); hint != "" {
		fmt.Fprintln(os.Stderr, hint)
	}
}
