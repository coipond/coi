package cli

import (
	"fmt"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/monitor"
)

// coi monitor rates attempts the firewall rejects with the [monitoring]
// rejected_burst_* settings, as the session monitor does.
func TestMonitorDetector_RejectedBurst(t *testing.T) {
	cfg := &config.Config{Monitoring: config.MonitoringConfig{RejectedBurstThreshold: 2, RejectedBurstWindowSec: 15}}
	d := newMonitorDetector(cfg)
	ts := time.Now()
	for i, want := range []monitor.ThreatLevel{monitor.ThreatLevelWarning, monitor.ThreatLevelHigh} {
		conn := monitor.Connection{
			Protocol:         "tcp",
			LocalAddr:        "10.47.62.50:40000",
			RemoteAddr:       fmt.Sprintf("10.0.0.%d:80", i+1),
			State:            "SYN_SENT",
			Suspicious:       true,
			SuspectReason:    "Private address (should be blocked by firewall)",
			FirewallRejected: true,
		}
		snapshot := monitor.MonitorSnapshot{
			Timestamp: ts.Add(time.Duration(i) * time.Second),
			Network:   monitor.NetworkStats{Connections: []monitor.Connection{conn}},
		}
		threats := d.Analyze(snapshot)
		if len(threats) != 1 || threats[0].Level != want {
			t.Fatalf("attempt %d: want one %s, got %+v", i+1, want, threats)
		}
	}
}
