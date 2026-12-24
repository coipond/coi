//go:build linux
// +build linux

package nftmonitor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/monitor"
)

// The nft monitor bounds its audit log the same way the security monitor
// does: aged entries go when the daemon's audit log starts, and the daily
// pass keeps a long-running container's log bounded.
func TestStartAuditLogPrunesAgedEntries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c1.jsonl")
	old := time.Now().Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	content := `{"timestamp":"` + old + `","title":"old"}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	agedDay := auditfile.DayPath(path, time.Now().Add(-31*24*time.Hour))
	if err := os.WriteFile(agedDay, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	a, err := startAuditLog(t.Context(), Config{AuditLogPath: path, AuditLogRetentionDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(path)
		_, dayErr := os.Stat(agedDay)
		if len(data) == 0 && os.IsNotExist(dayErr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the nft monitor did not prune the aged audit entry at start")
}

// The audit pruner must stop with the daemon: StartDaemon binds it to the
// daemon's context, so Stop, or a start that fails after the log opened,
// ends it. A pruner bound to the caller's context would outlive the daemon
// and keep pruning a closed log whose lock is released.
func TestStartDaemonBindsAuditPrunerToDaemonContext(t *testing.T) {
	orig := startPruning
	defer func() { startPruning = orig }()

	var mu sync.Mutex
	var prunerCtx context.Context
	startPruning = func(ctx context.Context, a *monitor.AuditLog, cfg Config) {
		mu.Lock()
		defer mu.Unlock()
		prunerCtx = ctx
	}

	cfg := Config{
		ContainerName:         "coi-test-1",
		AuditLogPath:          filepath.Join(t.TempDir(), "c1-nft.jsonl"),
		AuditLogRetentionDays: 30,
	}
	// Without nftables or the journal StartDaemon fails after the audit log
	// opened; on a full host it succeeds and Stop ends the daemon. Either
	// way the daemon's context must be over when StartDaemon returns.
	if d, err := StartDaemon(context.Background(), cfg); err == nil {
		if err := d.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
	}

	mu.Lock()
	got := prunerCtx
	mu.Unlock()
	if got == nil {
		t.Fatal("StartDaemon never started the audit pruner")
	}
	select {
	case <-got.Done():
	default:
		t.Fatal("the audit pruner's context outlived the daemon: StartDaemon must bind it to the daemon's context")
	}
}

// TestDaemonErrorsRouteToOnError verifies that daemon errors are routed
// through the OnError callback rather than printed directly to stdout via
// fmt.Printf. Direct stdout writes corrupt the TUI.
//
// The test creates a daemon with a responder that will fail (trying to pause
// a non-existent container on a HIGH-level threat), then verifies the error
// is captured via OnError and nothing leaks to stdout.
func TestDaemonErrorsRouteToOnError(t *testing.T) {
	// Create a temporary audit log
	tmpDir := t.TempDir()
	auditLogPath := filepath.Join(tmpDir, "audit.jsonl")
	auditLog, err := monitor.NewAuditLog(auditLogPath)
	if err != nil {
		t.Fatalf("Failed to create audit log: %v", err)
	}
	defer auditLog.Close()

	// Track errors received through OnError callback
	var mu sync.Mutex
	var capturedErrors []error

	cfg := Config{
		ContainerName: "nonexistent-test-container",
		ContainerIP:   "10.0.0.99",
		OnError: func(err error) {
			mu.Lock()
			capturedErrors = append(capturedErrors, err)
			mu.Unlock()
		},
	}

	// Create responder that will try to pause a non-existent container (will fail)
	responder := monitor.NewResponder(
		cfg.ContainerName,
		true,  // autoPauseOnHigh - triggers pause on HIGH threats
		false, // autoKillOnCritical
		auditLog,
		nil, // onThreat
	)

	// Create event channel (replaces real log reader)
	eventChan := make(chan *NetworkEvent, 10)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Build daemon manually to avoid requiring real nftables/journald
	daemon := &Daemon{
		config:    &cfg,
		detector:  NewNetworkDetector(&cfg),
		responder: responder,
		auditLog:  auditLog,
		ctx:       ctx,
		cancel:    cancel,
		logReader: &LogReader{
			config:    &cfg,
			eventChan: eventChan,
		},
	}

	// Start processEvents in background
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		daemon.processEvents()
	}()

	// Capture stdout to detect the bug (fmt.Printf writes to stdout)
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("Failed to create pipe: %v", err)
	}
	os.Stdout = w

	// Send an event to an RFC1918 address - this triggers a HIGH-level threat.
	// With autoPauseOnHigh=true, the responder will try to pause the
	// non-existent container and fail, producing an error that should go
	// through OnError, not fmt.Printf.
	eventChan <- &NetworkEvent{
		Timestamp:   time.Now(),
		ContainerIP: "10.0.0.99",
		SrcIP:       "10.0.0.99",
		DstIP:       "192.168.1.1",
		DstPort:     80,
		Protocol:    "TCP",
	}

	// Give processEvents time to handle the event
	time.Sleep(500 * time.Millisecond)

	// Restore stdout and read captured output
	w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("Failed to read captured stdout: %v", err)
	}
	stdoutOutput := buf.String()

	// Cancel context to stop processEvents
	cancel()
	wg.Wait()

	// The responder.Handle() should have failed (non-existent container).
	// Verify: the error should NOT appear on stdout (that's the bug).
	if stdoutOutput != "" {
		t.Errorf("Bug: daemon printed to stdout (corrupts TUI): %q\n"+
			"Errors should be routed through OnError callback instead of fmt.Printf",
			stdoutOutput)
	}

	// Verify: the error should have been captured via OnError callback.
	mu.Lock()
	errorCount := len(capturedErrors)
	mu.Unlock()

	if errorCount == 0 {
		t.Error("Expected errors to be captured through OnError callback, but none were received")
	} else {
		mu.Lock()
		t.Logf("OnError captured %d error(s): %v", errorCount, capturedErrors[0])
		mu.Unlock()
	}
}

// TestNftEventToNetworkThreat verifies the conversion from nftmonitor.NetworkEvent
// to monitor.NetworkThreat used when forwarding threats to the responder.
func TestNftEventToNetworkThreat(t *testing.T) {
	t.Run("nil event returns nil", func(t *testing.T) {
		result := nftEventToNetworkThreat(nil)
		if result != nil {
			t.Errorf("nftEventToNetworkThreat(nil) = %v, want nil", result)
		}
	})

	t.Run("converts fields correctly", func(t *testing.T) {
		event := &NetworkEvent{
			Timestamp:   time.Now(),
			ContainerIP: "10.0.0.50",
			SrcIP:       "10.0.0.50",
			SrcPort:     12345,
			DstIP:       "192.168.1.1",
			DstPort:     4444,
			Protocol:    "TCP",
		}

		result := nftEventToNetworkThreat(event)
		if result == nil {
			t.Fatal("nftEventToNetworkThreat returned nil for non-nil event")
		}

		if result.Connection.Protocol != "TCP" {
			t.Errorf("Protocol = %q, want TCP", result.Connection.Protocol)
		}
		if result.Connection.LocalAddr != "10.0.0.50:12345" {
			t.Errorf("LocalAddr = %q, want 10.0.0.50:12345", result.Connection.LocalAddr)
		}
		if result.Connection.RemoteAddr != "192.168.1.1:4444" {
			t.Errorf("RemoteAddr = %q, want 192.168.1.1:4444", result.Connection.RemoteAddr)
		}
		if result.RemoteHost != "192.168.1.1" {
			t.Errorf("RemoteHost = %q, want 192.168.1.1", result.RemoteHost)
		}
		if result.Reason == "" {
			t.Error("Reason should not be empty")
		}
	})
}

// TestDaemonOnErrorNilSafe verifies that the daemon does not panic when
// OnError is nil and an error occurs. This ensures backward compatibility.
func TestDaemonOnErrorNilSafe(t *testing.T) {
	// Create a temporary audit log
	tmpDir := t.TempDir()
	auditLogPath := filepath.Join(tmpDir, "audit.jsonl")
	auditLog, err := monitor.NewAuditLog(auditLogPath)
	if err != nil {
		t.Fatalf("Failed to create audit log: %v", err)
	}
	defer auditLog.Close()

	// Config WITHOUT OnError (nil) - should not panic
	cfg := Config{
		ContainerName: "nonexistent-test-container",
		ContainerIP:   "10.0.0.99",
	}

	responder := monitor.NewResponder(
		cfg.ContainerName,
		true,  // autoPauseOnHigh
		false, // autoKillOnCritical
		auditLog,
		nil,
	)

	eventChan := make(chan *NetworkEvent, 10)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	daemon := &Daemon{
		config:    &cfg,
		detector:  NewNetworkDetector(&cfg),
		responder: responder,
		auditLog:  auditLog,
		ctx:       ctx,
		cancel:    cancel,
		logReader: &LogReader{
			config:    &cfg,
			eventChan: eventChan,
		},
	}

	// Start processEvents
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		daemon.processEvents()
	}()

	// Send an event that triggers a HIGH threat and pause error - should NOT panic
	eventChan <- &NetworkEvent{
		Timestamp:   time.Now(),
		ContainerIP: "10.0.0.99",
		SrcIP:       "10.0.0.99",
		DstIP:       "192.168.1.1",
		DstPort:     80,
		Protocol:    "TCP",
	}

	time.Sleep(500 * time.Millisecond)
	cancel()
	wg.Wait()

	// If we get here without panic, the test passes
	fmt.Fprintln(os.Stderr, "OnError=nil handled safely (no panic)")
}

// The nft monitor's responder must honor [monitoring] auto_pause_on_high /
// auto_kill_on_critical like the process monitor: with both off, HIGH and
// CRITICAL network threats are alerted and logged, never acted on (it used to
// hard-code both to true).
func TestNewResponderHonorsAutoResponseSettings(t *testing.T) {
	auditLogPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := monitor.NewAuditLog(auditLogPath)
	if err != nil {
		t.Fatalf("Failed to create audit log: %v", err)
	}
	defer auditLog.Close()

	var actions []string
	r := newResponder(Config{
		ContainerName: "coi-test-nonexistent-container",
		OnAction:      func(action, _ string) { actions = append(actions, action) },
	}, auditLog)

	for _, level := range []monitor.ThreatLevel{monitor.ThreatLevelHigh, monitor.ThreatLevelCritical} {
		threat := monitor.ThreatEvent{Level: level, Category: "network", Title: "test " + string(level)}
		if err := r.Handle(context.Background(), threat); err != nil {
			t.Fatalf("Handle(%s): %v", level, err)
		}
	}
	if len(actions) != 0 {
		t.Errorf("with auto-response off, no pause/kill expected, got %v", actions)
	}

	paths, err := auditfile.Files(auditLogPath)
	if err != nil {
		t.Fatal(err)
	}
	var data []byte
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, b...)
	}
	if n := bytes.Count(data, []byte(`"action":"alerted"`)); n != 2 {
		t.Errorf("want both threats logged as alerted, got %d:\n%s", n, data)
	}
}

// runDaemonWithPermits runs processEvents for cfg with a responder that only
// alerts, until the test ends. It returns the event input and the threats
// alerted.
func runDaemonWithPermits(t *testing.T, cfg *Config) (chan<- *NetworkEvent, <-chan monitor.ThreatEvent) {
	t.Helper()
	auditLog, err := monitor.NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	threats := make(chan monitor.ThreatEvent, 10)
	responder := monitor.NewResponder(cfg.ContainerName, false, false, auditLog, func(threat monitor.ThreatEvent) { threats <- threat })
	events := make(chan *NetworkEvent, 10)
	ctx, cancel := context.WithCancel(t.Context())
	daemon := &Daemon{
		config:    cfg,
		detector:  NewNetworkDetector(cfg),
		responder: responder,
		auditLog:  auditLog,
		ctx:       ctx,
		cancel:    cancel,
		logReader: &LogReader{config: cfg, eventChan: events},
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		daemon.processEvents()
	}()
	t.Cleanup(func() {
		cancel()
		wg.Wait()
		auditLog.Close()
	})
	return events, threats
}

// lanSYN is a TCP SYN from container 10.47.0.5 to the LAN host dst, port 3000.
func lanSYN(dst string) *NetworkEvent {
	return &NetworkEvent{Timestamp: time.Now(), ContainerIP: "10.47.0.5", SrcIP: "10.47.0.5", DstIP: dst, DstPort: 3000, Protocol: "TCP", Flags: "SYN"}
}

// nextThreat returns the next threat alerted, failing the test after 10s.
func nextThreat(t *testing.T, threats <-chan monitor.ThreatEvent) monitor.ThreatEvent {
	t.Helper()
	select {
	case threat := <-threats:
		return threat
	case <-time.After(10 * time.Second):
		t.Fatal("no threat alerted")
		return monitor.ThreatEvent{}
	}
}

// At session start the firewall rules are still being read in the
// background; until then the permit check knows only [[network.hosts]]. The
// first event waits for that read, so a LAN host the firewall accepts under
// allow_local_network_access is not flagged, while one it rejects still is.
func TestDaemon_FirstEventWaitsForPermits(t *testing.T) {
	ready := make(chan struct{})
	var read atomic.Bool
	cfg := &Config{
		ContainerName: "c",
		ContainerIP:   "10.47.0.5",
		NetworkMode:   config.NetworkModeRestricted,
		GatewayIP:     "10.47.0.1",
		PermittedDestination: func(_, ip string, _ int) bool {
			return read.Load() && ip == "192.168.1.20"
		},
		PermittedDestinationReady: ready,
	}
	events, threats := runDaemonWithPermits(t, cfg)

	events <- lanSYN("192.168.1.20")
	events <- lanSYN("192.168.1.30")
	time.AfterFunc(100*time.Millisecond, func() {
		read.Store(true)
		close(ready)
	})

	threat := nextThreat(t, threats)
	if !strings.Contains(threat.Description, "192.168.1.30:3000") {
		t.Fatalf("first threat: got %q, want only the LAN host the firewall rejects", threat.Description)
	}
}

// A first rule read that never finishes holds events back at most
// monitor.AwaitPermitsReady's timeout, reported through OnError; events are
// then checked against the configured hosts.
func TestDaemon_PermitsReadyTimeout(t *testing.T) {
	errs := make(chan error, 1)
	cfg := &Config{
		ContainerName:             "c",
		ContainerIP:               "10.47.0.5",
		NetworkMode:               config.NetworkModeRestricted,
		GatewayIP:                 "10.47.0.1",
		PermittedDestination:      func(string, string, int) bool { return false },
		PermittedDestinationReady: make(chan struct{}),
		OnError:                   func(err error) { errs <- err },
	}
	events, threats := runDaemonWithPermits(t, cfg)

	events <- lanSYN("192.168.1.20")
	if threat := nextThreat(t, threats); !strings.Contains(threat.Description, "192.168.1.20:3000") {
		t.Fatalf("got %q, want the LAN host flagged after the timeout", threat.Description)
	}
	select {
	case err := <-errs:
		if !strings.Contains(err.Error(), "firewall rules not read after") {
			t.Errorf("OnError got %v, want the permit timeout", err)
		}
	default:
		t.Error("the permit timeout was not reported through OnError")
	}
}
