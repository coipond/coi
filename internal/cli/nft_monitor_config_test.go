package cli

import (
	"testing"

	"github.com/coipond/coi/internal/config"
)

// The nft monitor gets the [monitoring] rejected_burst_* settings.
func TestNFTMonitorConfig_RejectedBurst(t *testing.T) {
	cfg := &config.Config{Monitoring: config.MonitoringConfig{RejectedBurstThreshold: 4, RejectedBurstWindowSec: 15}}
	got := nftMonitorConfig(cfg, "c1", "10.0.0.2", "10.0.0.1", "/tmp/c1-nft.jsonl", nil, nil, nil, nil)
	if got.RejectedBurstThreshold != 4 || got.RejectedBurstWindowSec != 15 {
		t.Errorf("want 4 / 15, got %d / %d", got.RejectedBurstThreshold, got.RejectedBurstWindowSec)
	}
}

// The nft monitor's first event waits for the session's permit refresh.
func TestNFTMonitorConfig_PermitsReady(t *testing.T) {
	ready := make(chan struct{})
	got := nftMonitorConfig(config.GetDefaultConfig(), "c1", "10.0.0.2", "10.0.0.1", "/tmp/c1-nft.jsonl", nil, nil, ready, nil)
	if got.PermittedDestinationReady != ready {
		t.Error("PermittedDestinationReady is not the permits' ready channel")
	}
}

// The nft monitor gets [monitoring] audit_log_retention_days.
func TestNFTMonitorConfig_AuditLogRetention(t *testing.T) {
	seven := 7
	cfg := &config.Config{Monitoring: config.MonitoringConfig{AuditLogRetentionDays: &seven}}
	got := nftMonitorConfig(cfg, "c1", "10.0.0.2", "10.0.0.1", "/tmp/c1-nft.jsonl", nil, nil, nil, nil)
	if got.AuditLogRetentionDays != 7 {
		t.Errorf("AuditLogRetentionDays %d, want 7", got.AuditLogRetentionDays)
	}
}

// The nft monitor sees packet attempts, never a socket past its handshake:
// the permit check it gets answers established=false.
func TestNFTMonitorConfig_PermitsAnswerNotEstablished(t *testing.T) {
	asked := []bool{}
	permitted := func(_, _ string, _ int, established bool) bool {
		asked = append(asked, established)
		return true
	}
	got := nftMonitorConfig(config.GetDefaultConfig(), "c1", "10.0.0.2", "10.0.0.1", "/tmp/c1-nft.jsonl", nil, permitted, nil, nil)
	if got.PermittedDestination == nil || !got.PermittedDestination("tcp", "10.47.0.1", 59322) {
		t.Fatal("the nft monitor must get the permit check")
	}
	if len(asked) != 1 || asked[0] {
		t.Errorf("the nft permit check passed established=%v, want [false]", asked)
	}
}

// Without a permit check (open mode, no IP) the nft monitor gets none: a
// wrapped nil would panic on the first packet instead of meaning "no verdict".
func TestNFTMonitorConfig_NoPermitsStaysNil(t *testing.T) {
	got := nftMonitorConfig(config.GetDefaultConfig(), "c1", "10.0.0.2", "10.0.0.1", "/tmp/c1-nft.jsonl", nil, nil, nil, nil)
	if got.PermittedDestination != nil {
		t.Error("want no permit check, got one")
	}
}
