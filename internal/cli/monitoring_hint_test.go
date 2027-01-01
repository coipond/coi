package cli

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

func TestMonitoringOffHint(t *testing.T) {
	tests := []struct {
		name       string
		mode       config.NetworkMode
		monitoring *bool
		want       bool
	}{
		{"restricted, monitoring off", config.NetworkModeRestricted, boolPtr(false), true},
		{"allowlist, monitoring off", config.NetworkModeAllowlist, boolPtr(false), true},
		{"restricted, monitoring unset", config.NetworkModeRestricted, nil, true},
		{"restricted, monitoring on", config.NetworkModeRestricted, boolPtr(true), false},
		{"allowlist, monitoring on", config.NetworkModeAllowlist, boolPtr(true), false},
		{"open, monitoring off", config.NetworkModeOpen, boolPtr(false), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Network.Mode = tt.mode
			cfg.Monitoring.Enabled = tt.monitoring

			got := monitoringOffHint(cfg)
			if (got != "") != tt.want {
				t.Fatalf("monitoringOffHint() = %q, want hint: %v", got, tt.want)
			}
			if tt.want {
				if strings.Contains(got, "\n") {
					t.Errorf("hint must be one line, got %q", got)
				}
				if !strings.Contains(got, "[monitoring] enabled = true") {
					t.Errorf("hint must say how to turn monitoring on, got %q", got)
				}
			}
		})
	}
}

// canary_files without monitoring plants nothing, which is said once in
// every network mode.
func TestMonitoringOffHint_CanaryFiles(t *testing.T) {
	for _, mode := range []config.NetworkMode{config.NetworkModeRestricted, config.NetworkModeOpen} {
		cfg := &config.Config{}
		cfg.Network.Mode = mode
		cfg.Monitoring.CanaryFiles = boolPtr(true)
		got := monitoringOffHint(cfg)
		if !strings.Contains(got, "no canary files are planted; set [monitoring] enabled = true") || strings.Contains(got, "\n") {
			t.Errorf("%s: monitoringOffHint() = %q, want one canary warning", mode, got)
		}
		cfg.Monitoring.Enabled = boolPtr(true)
		if got := monitoringOffHint(cfg); got != "" {
			t.Errorf("%s, monitoring on: monitoringOffHint() = %q, want none", mode, got)
		}
	}
}

func TestMonitoringPhasesPrintMonitoringOffHint(t *testing.T) {
	for _, mode := range []config.NetworkMode{config.NetworkModeRestricted, config.NetworkModeAllowlist, config.NetworkModeOpen} {
		cfg := &config.Config{}
		cfg.Network.Mode = mode
		a := &App{cfg: cfg}
		want := mode != config.NetworkModeOpen

		phases := map[string]session.Phase{
			"shell": a.startMonitoringPhase(&shellState{result: &session.SetupResult{SecurityAppliedAt: time.Now()}}),
			"run":   a.startMonitoringRunPhase(&runState{securityAppliedAt: time.Now()}),
		}
		for name, phase := range phases {
			t.Run(string(mode)+"/"+name, func(t *testing.T) {
				var runErr error
				got := captureOutput(t, &os.Stderr, func() {
					_, runErr = phase.Run(t.Context())
				})
				if runErr != nil {
					t.Fatalf("Run: %v", runErr)
				}
				if has := strings.Contains(got, "security monitoring is off"); has != want {
					t.Errorf("hint printed = %v, want %v; stderr:\n%s", has, want, got)
				}
			})
		}
	}
}
