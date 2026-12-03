package cli

import (
	"context"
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

// fakeEgressPermits records how coi monitor readies its permit rules.
type fakeEgressPermits struct {
	refreshed, started int
}

func (f *fakeEgressPermits) Refresh() { f.refreshed++ }

func (f *fakeEgressPermits) Start(context.Context, time.Duration) { f.started++ }

func (f *fakeEgressPermits) Permits(_, ip string, _ int) bool { return ip == "10.0.0.20" }

// A one-shot coi monitor reads the permit rules before it collects; watch mode
// leaves the first read to Start. Either way the check is the permits' own.
func TestMonitorPermitted_ReadsRules(t *testing.T) {
	for _, watch := range []bool{false, true} {
		f := &fakeEgressPermits{}
		permitted := monitorPermitted(t.Context(), f, watch)
		wantRefreshed, wantStarted := 1, 0
		if watch {
			wantRefreshed, wantStarted = 0, 1
		}
		if f.refreshed != wantRefreshed || f.started != wantStarted {
			t.Errorf("watch=%t: refreshed %d, started %d; want %d, %d", watch, f.refreshed, f.started, wantRefreshed, wantStarted)
		}
		if permitted == nil || !permitted("udp", "10.0.0.20", 8080) || permitted("udp", "10.0.0.1", 8080) {
			t.Errorf("watch=%t: permitted is not the permits' check", watch)
		}
	}
}
