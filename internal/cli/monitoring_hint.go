package cli

import (
	"fmt"
	"os"

	"github.com/coipond/coi/internal/config"
)

// monitoringOffHint returns a one-line note (or "") that security monitoring
// is off while the network mode is restricted or allowlist. Monitoring is
// opt-in, so a user who chose an enforcing mode may believe a reverse shell or
// exfiltration attempt would be caught. Not shown in open mode, where coi
// makes no isolation claim.
func monitoringOffHint(cfg *config.Config) string {
	if config.BoolVal(cfg.Monitoring.Enabled) {
		return ""
	}
	if cfg.Network.Mode != config.NetworkModeRestricted && cfg.Network.Mode != config.NetworkModeAllowlist {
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
