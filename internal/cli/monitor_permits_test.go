package cli

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
)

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

// Refresh counts a rule read.
func (f *fakeEgressPermits) Refresh() { f.refreshed++ }

// Start counts a background refresh start.
func (f *fakeEgressPermits) Start(context.Context, time.Duration) { f.started++ }

// Permits accepts 10.0.0.20 only.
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
