package cli

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/network"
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
	ready              chan struct{}
}

// Refresh counts a rule read.
func (f *fakeEgressPermits) Refresh() { f.refreshed++ }

// Start counts a background refresh start.
func (f *fakeEgressPermits) Start(context.Context, time.Duration) { f.started++ }

// Ready returns the fake's ready channel.
func (f *fakeEgressPermits) Ready() <-chan struct{} { return f.ready }

// Permits accepts 10.0.0.20 only.
func (f *fakeEgressPermits) Permits(_, ip string, _ int) bool { return ip == "10.0.0.20" }

// A one-shot coi monitor reads the permit rules before it collects; watch mode
// leaves the first read to Start, and its first collection waits for that
// read. Either way the check is the permits' own.
func TestMonitorPermitted_ReadsRules(t *testing.T) {
	for _, watch := range []bool{false, true} {
		f := &fakeEgressPermits{ready: make(chan struct{})}
		permitted, ready := monitorPermitted(t.Context(), f, watch)
		wantRefreshed, wantStarted := 1, 0
		var wantReady <-chan struct{}
		if watch {
			wantRefreshed, wantStarted, wantReady = 0, 1, f.ready
		}
		if f.refreshed != wantRefreshed || f.started != wantStarted {
			t.Errorf("watch=%t: refreshed %d, started %d; want %d, %d", watch, f.refreshed, f.started, wantRefreshed, wantStarted)
		}
		if ready != wantReady {
			t.Errorf("watch=%t: ready %v, want %v", watch, ready, wantReady)
		}
		if permitted == nil || !permitted("udp", "10.0.0.20", 8080) || permitted("udp", "10.0.0.1", 8080) {
			t.Errorf("watch=%t: permitted is not the permits' check", watch)
		}
	}
}

// The first collection of coi monitor --watch waits until the permits' first
// read has finished.
func TestNewMonitorCollector_FirstCollectWaitsForPermits(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ready := make(chan struct{})
	const hold = 300 * time.Millisecond
	time.AfterFunc(hold, func() { close(ready) })
	c := newMonitorCollector("c1", nil, func(string, string, int) bool { return false }, ready)
	start := time.Now()
	if _, err := c.Collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < hold {
		t.Fatalf("first collection took %s, want it to wait %s for the permits", elapsed, hold)
	}
}

// The session's permit refresh hands its ready channel on, and the channel
// closes once the first refresh has finished.
func TestRunEgressPermits_Ready(t *testing.T) {
	prev := network.SudoEnabled()
	network.SetSudoAllowed(false) // the first refresh fails at once
	t.Cleanup(func() { network.SetSudoAllowed(prev) })
	permits := network.NewEgressPermits("10.0.0.2", nil, nil)
	permitted, ready, stop := runEgressPermits(t.Context(), permits)
	defer stop()
	if permitted == nil || ready != permits.Ready() {
		t.Fatal("runEgressPermits does not return the permits' check and ready channel")
	}
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("ready not closed after the first refresh")
	}

	permitted, ready, stop = runEgressPermits(t.Context(), nil)
	stop()
	if permitted != nil || ready != nil {
		t.Error("no permits: want no check and no ready channel")
	}
}

// The security monitor's first poll waits for the session's permit refresh.
func TestMonitorDaemonConfig_PermitsReady(t *testing.T) {
	ready := make(chan struct{})
	got := monitorDaemonConfig(config.GetDefaultConfig(), "c1", "/ws", "/tmp/c1.jsonl", nil, nil, ready, nil)
	if got.PermittedDestinationReady != ready {
		t.Error("PermittedDestinationReady is not the permits' ready channel")
	}
}
