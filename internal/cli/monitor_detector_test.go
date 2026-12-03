package cli

import (
	"fmt"
	"os"
	"strings"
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

// coi monitor asks Incus for the container's IP once: with none (stopped, no
// lease yet) it goes on without the firewall-permit check instead of waiting.
func TestMonitorEgressPermits_NoIPDoesNotWait(t *testing.T) {
	logPath := fakeIncusLog(t)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	a := &App{cfg: cfg}

	start := time.Now()
	if permits := a.newEgressPermits("c1", monitorContainerIP); permits != nil {
		t.Fatal("want no permits without an IP")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("lookup took %s", elapsed)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "\n"); n != 1 {
		t.Fatalf("want one incus call, got %d:\n%s", n, data)
	}
}
