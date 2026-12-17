package cli

import (
	"slices"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// monitorDomainsConfig is an allowlist config holding the user's 1.1.1.1 and a
// project's pending 9.9.9.9 (literal IPs: no DNS).
func monitorDomainsConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := monitorCollectorTestConfig(t, config.NetworkModeAllowlist)
	t.Setenv(session.TrustEnvVar, "")
	cfg.Network.AllowedDomains = []string{"1.1.1.1"}
	cfg.Network.PendingDomains = []config.PendingDomains{{Source: "/ws/.coi/config.toml", Domains: []string{"9.9.9.9"}}}
	return cfg
}

// With no saved session state coi monitor checks with its own config: an
// approved project list is in the allowed CIDRs, as the firewall has it.
func TestMonitorSetup_ApprovedProjectDomainsAreAllowed(t *testing.T) {
	cfg := monitorDomainsConfig(t)
	if _, err := session.TrustDomains(cfg.Network.PendingDomains); err != nil {
		t.Fatal(err)
	}
	getIP, _ := countingIP("10.47.0.5")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, getIP)
	defer stop()
	for _, want := range []string{"1.1.1.1/32", "9.9.9.9/32"} {
		if !slices.Contains(got.AllowedCIDRs, want) {
			t.Errorf("AllowedCIDRs = %v, want %s in it", got.AllowedCIDRs, want)
		}
	}
	if slices.Contains(cfg.Network.AllowedDomains, "9.9.9.9") {
		t.Error("monitorSetup changed the command's own config")
	}
}

func TestMonitorSetup_UnapprovedProjectDomainsAreNotAllowed(t *testing.T) {
	cfg := monitorDomainsConfig(t)
	getIP, _ := countingIP("10.47.0.5")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, getIP)
	defer stop()
	if !slices.Contains(got.AllowedCIDRs, "1.1.1.1/32") || slices.Contains(got.AllowedCIDRs, "9.9.9.9/32") {
		t.Errorf("AllowedCIDRs = %v, want 1.1.1.1/32 without 9.9.9.9/32", got.AllowedCIDRs)
	}
}

// The state a launch saved was gated then, and holds no pending entry: it is
// used as saved, not gated again with this directory's project config.
func TestMonitorSetup_SavedStateListStaysAsSaved(t *testing.T) {
	cfg := monitorDomainsConfig(t)
	if _, err := session.TrustDomains(cfg.Network.PendingDomains); err != nil {
		t.Fatal(err)
	}
	writeSessionState(t, config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"5.5.5.5"}},
		config.MonitoringConfig{}, time.Now().Add(-time.Minute))
	getIP, _ := countingIP("10.47.0.5")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, getIP)
	defer stop()
	if !slices.Contains(got.AllowedCIDRs, "5.5.5.5/32") || slices.Contains(got.AllowedCIDRs, "9.9.9.9/32") {
		t.Errorf("AllowedCIDRs = %v, want the saved 5.5.5.5/32 alone", got.AllowedCIDRs)
	}
}
