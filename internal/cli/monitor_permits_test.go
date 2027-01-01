package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/nftmonitor"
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
func (f *fakeEgressPermits) Permits(_, ip string, _ int, _ bool) bool { return ip == "10.0.0.20" }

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
		if permitted == nil || !permitted("udp", "10.0.0.20", 8080, false) || permitted("udp", "10.0.0.1", 8080, false) {
			t.Errorf("watch=%t: permitted is not the permits' check", watch)
		}
	}
}

// monitorCollectorTestConfig returns the default config in mode with a
// [[network.hosts]] entry that names port 8080, and turns sudo off so the
// permits' rule reads fail at once.
func monitorCollectorTestConfig(t *testing.T, mode config.NetworkMode) *config.Config {
	t.Helper()
	t.Setenv("HOME", t.TempDir()) // no runtime host ports record
	prev := network.SudoEnabled()
	network.SetSudoAllowed(false)
	t.Cleanup(func() { network.SetSudoAllowed(prev) })
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = mode
	cfg.Network.Hosts = []config.HostEntry{{IP: "192.168.1.50", Ports: []int{8080}}}
	return cfg
}

// countingIP returns a container IP lookup answering ip and the count of its
// calls.
func countingIP(ip string) (func(string) (string, error), *int) {
	calls := 0
	return func(string) (string, error) {
		calls++
		return ip, nil
	}, &calls
}

// coi monitor gives its collector the session monitor's network inputs: the
// mode, the gateway, the firewall permits and the explicit port permits of
// [[network.hosts]].
func TestMonitorSetup_Restricted(t *testing.T) {
	cfg := monitorCollectorTestConfig(t, config.NetworkModeRestricted)
	getIP, calls := countingIP("10.47.0.5")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, getIP)
	defer stop()

	if got.NetworkMode != config.NetworkModeRestricted {
		t.Errorf("NetworkMode = %q, want restricted", got.NetworkMode)
	}
	if got.Gateway == nil {
		t.Error("no gateway lookup: DNS to the gateway would be flagged")
	}
	if got.PermittedDestination == nil {
		t.Error("no firewall-permit check")
	}
	if got.PermittedDestinationReady != nil {
		t.Error("a one-shot collection reads the rules first and must not wait")
	}
	if got.ExplicitPortPermit == nil || !got.ExplicitPortPermit("tcp", "192.168.1.50", 8080) {
		t.Error("the [[network.hosts]] port 8080 has no explicit permit")
	}
	if got.ExplicitPortPermit("tcp", "192.168.1.50", 4444) {
		t.Error("port 4444 is not named in [[network.hosts]] but has an explicit permit")
	}
	if got.AllowedCIDRs != nil || got.AllowedCIDRsProvider != nil {
		t.Error("restricted mode has no allowlist")
	}
	if *calls != 1 {
		t.Errorf("container IP looked up %d times, want 1", *calls)
	}
}

// In watch mode the first collection of coi monitor waits until the
// firewall permits' first read has finished.
func TestMonitorSetup_WatchWaitsForPermits(t *testing.T) {
	cfg := monitorCollectorTestConfig(t, config.NetworkModeRestricted)
	getIP, _ := countingIP("10.47.0.5")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", true, getIP)
	defer stop()
	if got.PermittedDestinationReady == nil {
		t.Fatal("the first collection does not wait for the permits")
	}
	select {
	case <-got.PermittedDestinationReady:
	case <-time.After(5 * time.Second):
		t.Fatal("ready not closed after the first refresh")
	}
}

// coi monitor's permit check permits the container's own address once the rules
// are read: a connection to it never leaves the container. Another private
// address stays rejected.
func TestMonitorSetup_OwnAddress(t *testing.T) {
	for _, watch := range []bool{false, true} {
		fakeBridgeHost(t, "c1", "incusbr0")
		got, _, stop := restrictedApp().monitorSetup(t.Context(), "c1", watch, monitorContainerIP)
		if got.PermittedDestination == nil {
			t.Fatal("no firewall-permit check")
		}
		if watch {
			if got.PermittedDestinationReady == nil {
				t.Fatal("the first collection does not wait for the permits")
			}
			select {
			case <-got.PermittedDestinationReady:
			case <-time.After(5 * time.Second):
				t.Fatal("ready not closed after the first refresh")
			}
		}
		if !got.PermittedDestination("tcp", "10.99.0.5", 3000, false) {
			t.Errorf("watch=%t: a connection to the container's own address must be permitted", watch)
		}
		if got.PermittedDestination("tcp", "10.99.0.9", 3000, false) {
			t.Errorf("watch=%t: another private address must stay rejected", watch)
		}
		stop()
	}
}

// coi shell, the supervisor and coi run all start the session monitor through
// startSessionMonitoring (phases_shell.go, supervise.go, phases_run.go): its
// collector gets the permit check that permits the container's own address.
func TestStartSessionMonitoring_OwnAddress(t *testing.T) {
	fakeBridgeHost(t, "c1", "incusbr0")
	on := true
	cfg := restrictedApp().cfg
	cfg.Monitoring.Enabled = &on
	cfgs := captureDaemonConfigs(t)
	a := &App{cfg: cfg}
	var mon monitor.MonitorDaemon
	var nft nftmonitor.NFTMonitorDaemon
	teardown := a.startSessionMonitoring(t.Context(), "c1", t.TempDir(), false, logger.NewDiscard(), &mon, &nft)
	if teardown == nil {
		t.Fatal("monitoring is enabled: startSessionMonitoring returned no teardown")
	}
	defer teardown()

	got := nextDaemonConfig(t, cfgs)
	if got.PermittedDestination == nil || got.PermittedDestinationReady == nil {
		t.Fatal("the session monitor has no firewall-permit check")
	}
	select {
	case <-got.PermittedDestinationReady:
	case <-time.After(5 * time.Second):
		t.Fatal("ready not closed after the first refresh")
	}
	if !got.PermittedDestination("tcp", "10.99.0.5", 3000, false) {
		t.Error("a connection to the container's own address must be permitted")
	}
	if got.PermittedDestination("tcp", "10.99.0.9", 3000, false) {
		t.Error("another private address must stay rejected")
	}
}

// In allowlist mode coi monitor checks connections against the allowed
// domains, reads the live nft allowlist, and counts a :ports suffix as an
// explicit port permit. The container IP is looked up once for both.
func TestMonitorSetup_Allowlist(t *testing.T) {
	cfg := monitorCollectorTestConfig(t, config.NetworkModeAllowlist)
	cfg.Network.AllowedDomains = []string{"203.0.113.7", "198.51.100.9:4444"}
	getIP, calls := countingIP("10.47.0.5")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, getIP)
	defer stop()

	if got.NetworkMode != config.NetworkModeAllowlist {
		t.Errorf("NetworkMode = %q, want allowlist", got.NetworkMode)
	}
	if !slices.Contains(got.AllowedCIDRs, "203.0.113.7/32") {
		t.Errorf("AllowedCIDRs = %v, want 203.0.113.7/32", got.AllowedCIDRs)
	}
	if got.AllowedCIDRsProvider == nil {
		t.Error("no live allowlist read")
	}
	if !got.ExplicitPortPermit("tcp", "198.51.100.9", 4444) {
		t.Error("the allowed_domains :4444 suffix has no explicit permit")
	}
	if *calls != 1 {
		t.Errorf("container IP looked up %d times, want 1", *calls)
	}
}

// Allowed domains that all fail to resolve leave the allowlist check on.
func TestMonitorSetup_AllowlistUnresolved(t *testing.T) {
	cfg := monitorCollectorTestConfig(t, config.NetworkModeAllowlist)
	cfg.Network.AllowedDomains = nil
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, func(string) (string, error) { return "", nil })
	defer stop()
	if !slices.Equal(got.AllowedCIDRs, []string{"255.255.255.255/32"}) {
		t.Errorf("AllowedCIDRs = %v, want the no-match placeholder", got.AllowedCIDRs)
	}
	if got.AllowedCIDRsProvider != nil {
		t.Error("a live allowlist read without a container IP")
	}
}

// writeSessionState writes the supervisor state of c1 with network and
// monitoring, and makes containerStartedAt report started.
func writeSessionState(t *testing.T, network config.NetworkConfig, monitoring config.MonitoringConfig, started time.Time) {
	t.Helper()
	statePath, _, err := supervisorPaths("c1")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(supervisorState{ContainerName: "c1", Network: network, Monitoring: monitoring})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	prev := containerStartedAt
	containerStartedAt = func(string) (time.Time, error) { return started, nil }
	t.Cleanup(func() { containerStartedAt = prev })
}

// rejectedAttemptLevels rates two firewall-rejected attempts to private
// addresses, one second apart, with d.
func rejectedAttemptLevels(d *monitor.Detector) []monitor.ThreatLevel {
	ts := time.Now()
	var levels []monitor.ThreatLevel
	for i := range 2 {
		conn := monitor.Connection{
			Protocol:         "udp",
			LocalAddr:        "10.47.62.50:40000",
			RemoteAddr:       fmt.Sprintf("10.0.0.%d:80", i+1),
			Suspicious:       true,
			SuspectReason:    "Private address (should be blocked by firewall)",
			FirewallRejected: true,
		}
		threats := d.Analyze(monitor.MonitorSnapshot{
			Timestamp: ts.Add(time.Duration(i) * time.Second),
			Network:   monitor.NetworkStats{Connections: []monitor.Connection{conn}},
		})
		for _, th := range threats {
			levels = append(levels, th.Level)
		}
	}
	return levels
}

// coi monitor checks a container with the network and monitoring settings
// its `coi shell` session saved for the supervisor, not with the config of
// the directory it runs in.
func TestMonitorSetup_SessionState(t *testing.T) {
	cfg := monitorCollectorTestConfig(t, config.NetworkModeRestricted)
	writeSessionState(t, config.NetworkConfig{Mode: config.NetworkModeOpen},
		config.MonitoringConfig{RejectedBurstThreshold: 2, RejectedBurstWindowSec: 60}, time.Now().Add(-time.Minute))
	getIP, calls := countingIP("10.47.0.5")
	got, detector, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, getIP)
	defer stop()

	if got.NetworkMode != config.NetworkModeOpen {
		t.Errorf("NetworkMode = %q, want the session's open", got.NetworkMode)
	}
	if got.PermittedDestination != nil || *calls != 0 {
		t.Error("an open-mode session has no firewall permits")
	}
	if got.ExplicitPortPermit("tcp", "192.168.1.50", 8080) {
		t.Error("the cwd config's [[network.hosts]] permit must not apply")
	}
	want := []monitor.ThreatLevel{monitor.ThreatLevelWarning, monitor.ThreatLevelHigh}
	if levels := rejectedAttemptLevels(detector); !slices.Equal(levels, want) {
		t.Errorf("levels = %v, want %v from the session's rejected_burst_threshold 2", levels, want)
	}
}

// A state written before the container's current start belongs to an earlier
// session: coi monitor uses the cwd config.
func TestMonitorSetup_StaleSessionState(t *testing.T) {
	cfg := monitorCollectorTestConfig(t, config.NetworkModeRestricted)
	writeSessionState(t, config.NetworkConfig{Mode: config.NetworkModeOpen},
		config.MonitoringConfig{RejectedBurstThreshold: 2, RejectedBurstWindowSec: 60}, time.Now().Add(time.Minute))
	getIP, _ := countingIP("10.47.0.5")
	got, detector, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, getIP)
	defer stop()

	if got.NetworkMode != config.NetworkModeRestricted {
		t.Errorf("NetworkMode = %q, want the cwd config's restricted", got.NetworkMode)
	}
	want := []monitor.ThreatLevel{monitor.ThreatLevelWarning, monitor.ThreatLevelWarning}
	if levels := rejectedAttemptLevels(detector); !slices.Equal(levels, want) {
		t.Errorf("levels = %v, want %v from the cwd config's threshold", levels, want)
	}
}

// Without the container's start time coi monitor cannot tell whether the
// state is the current session's: it uses the cwd config.
func TestMonitorSetup_SessionStateUnknownStart(t *testing.T) {
	cfg := monitorCollectorTestConfig(t, config.NetworkModeRestricted)
	writeSessionState(t, config.NetworkConfig{Mode: config.NetworkModeOpen}, config.MonitoringConfig{}, time.Time{})
	containerStartedAt = func(string) (time.Time, error) { return time.Time{}, errors.New("incus down") }
	getIP, _ := countingIP("10.47.0.5")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", false, getIP)
	defer stop()
	if got.NetworkMode != config.NetworkModeRestricted {
		t.Errorf("NetworkMode = %q, want the cwd config's restricted", got.NetworkMode)
	}
}

// coi monitor reads the addresses the firewall installed for an
// allowed_domains name with :ports: before a one-shot collection, and in the
// background in watch mode. So a connection to one its own lookup missed is
// not rated a suspicious port.
func TestMonitorSetup_ReadsPortPermits(t *testing.T) {
	for _, watch := range []bool{false, true} {
		cfg := monitorCollectorTestConfig(t, config.NetworkModeAllowlist)
		cfg.Network.AllowedDomains = []string{"proxy.example.invalid:8080"}
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		cache := &network.IPCache{Domains: map[string][]string{"proxy.example.invalid": {"203.0.113.31"}}}
		if err := network.NewCacheManager(home).Save("c1", cache); err != nil {
			t.Fatal(err)
		}
		getIP, _ := countingIP("")
		got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", watch, getIP)
		permitted := got.ExplicitPortPermit("tcp", "203.0.113.31", 8080)
		for deadline := time.Now().Add(5 * time.Second); watch && !permitted && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
			permitted = got.ExplicitPortPermit("tcp", "203.0.113.31", 8080)
		}
		stop()
		if !permitted {
			t.Errorf("watch=%t: the firewall's address for the :8080 name has no explicit permit", watch)
		}
	}
}

// coi monitor --watch keeps reading the firewall's addresses for an
// allowed_domains name with :ports, so an address the firewall installs
// during the watch gets the name's permit.
func TestMonitorSetup_WatchRereadsPortPermits(t *testing.T) {
	prev := explicitPortPermitsRefresh
	explicitPortPermitsRefresh = 20 * time.Millisecond
	t.Cleanup(func() { explicitPortPermitsRefresh = prev })
	cfg := monitorCollectorTestConfig(t, config.NetworkModeAllowlist)
	cfg.Network.AllowedDomains = []string{"proxy.example.invalid:8080"}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	getIP, _ := countingIP("")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", true, getIP)
	defer stop()

	cache := &network.IPCache{Domains: map[string][]string{"proxy.example.invalid": {"203.0.113.32"}}}
	if err := network.NewCacheManager(home).Save("c1", cache); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !got.ExplicitPortPermit("tcp", "203.0.113.32", 8080) {
		if time.Now().After(deadline) {
			t.Fatal("an address the firewall installed during the watch never got the name's permit")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Open mode needs no container IP: no firewall permits, no allowlist.
func TestMonitorSetup_Open(t *testing.T) {
	cfg := monitorCollectorTestConfig(t, config.NetworkModeOpen)
	getIP, calls := countingIP("10.47.0.5")
	got, _, stop := (&App{cfg: cfg}).monitorSetup(t.Context(), "c1", true, getIP)
	defer stop()
	if got.NetworkMode != config.NetworkModeOpen {
		t.Errorf("NetworkMode = %q, want open", got.NetworkMode)
	}
	if got.PermittedDestination != nil || got.PermittedDestinationReady != nil || got.AllowedCIDRsProvider != nil {
		t.Error("open mode has no firewall permits or allowlist")
	}
	if !got.ExplicitPortPermit("tcp", "192.168.1.50", 8080) {
		t.Error("the [[network.hosts]] port 8080 has no explicit permit")
	}
	if *calls != 0 {
		t.Errorf("container IP looked up %d times, want 0", *calls)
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

// The security monitor gets [monitoring] audit_log_retention_days; the
// shipped default is 30 days and an explicit 0 turns pruning off.
func TestMonitorDaemonConfig_AuditLogRetention(t *testing.T) {
	seven := 7
	zero := 0
	cfg := &config.Config{Monitoring: config.MonitoringConfig{AuditLogRetentionDays: &seven}}
	got := monitorDaemonConfig(cfg, "c1", "/ws", "/tmp/c1.jsonl", nil, nil, nil, nil)
	if got.AuditLogRetentionDays != 7 {
		t.Errorf("AuditLogRetentionDays %d, want 7", got.AuditLogRetentionDays)
	}
	cfg = &config.Config{Monitoring: config.MonitoringConfig{AuditLogRetentionDays: &zero}}
	got = monitorDaemonConfig(cfg, "c1", "/ws", "/tmp/c1.jsonl", nil, nil, nil, nil)
	if got.AuditLogRetentionDays != 0 {
		t.Errorf("explicit 0 must reach the daemon as 0 (keep everything), got %d", got.AuditLogRetentionDays)
	}
	def := monitorDaemonConfig(config.GetDefaultConfig(), "c1", "/ws", "/tmp/c1.jsonl", nil, nil, nil, nil)
	if def.AuditLogRetentionDays != 30 {
		t.Errorf("default AuditLogRetentionDays %d, want 30", def.AuditLogRetentionDays)
	}
}
