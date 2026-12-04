package monitor

import (
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// M1: the collector must prefer the live-allowlist provider when it yields
// entries, and fall back to the static snapshot when the provider is nil or
// returns nothing — so it is never worse than the pre-provider behavior.
func TestCollector_CurrentAllowedCIDRs(t *testing.T) {
	static := []string{"1.1.1.1/32"}

	// No provider → static snapshot.
	c := NewCollector("c", "", "/ws", static)
	if got := c.currentAllowedCIDRs(); !reflect.DeepEqual(got, static) {
		t.Errorf("no provider: got %v want %v", got, static)
	}

	// Provider yields entries → live wins.
	live := []string{"2.2.2.2/32", "3.3.3.3/32"}
	c.SetAllowedCIDRsProvider(func() []string { return live })
	if got := c.currentAllowedCIDRs(); !reflect.DeepEqual(got, live) {
		t.Errorf("live provider: got %v want %v", got, live)
	}

	// Provider returns nothing (read failed / empty) → fall back to static.
	c.SetAllowedCIDRsProvider(func() []string { return nil })
	if got := c.currentAllowedCIDRs(); !reflect.DeepEqual(got, static) {
		t.Errorf("empty provider fallback: got %v want %v", got, static)
	}
}

// A flow seen allowed stays unflagged after its address leaves the allowlist
// (the firewall keeps it open); a new flow to that address is still flagged.
func TestCollector_KeepPermittedFlows(t *testing.T) {
	held := Connection{Protocol: "tcp", LocalAddr: "10.0.0.2:40000", RemoteAddr: "2.2.2.2:443", State: "ESTABLISHED"}
	fresh := Connection{Protocol: "tcp", LocalAddr: "10.0.0.2:40001", RemoteAddr: "2.2.2.2:443", State: "ESTABLISHED"}
	poll := func(c *Collector, allowed []string, conns ...Connection) NetworkStats {
		stats := NetworkStats{Connections: conns}
		for i := range stats.Connections {
			if reason := checkSuspicious(stats.Connections[i], config.NetworkModeAllowlist, allowed, nil, nil, nil); reason != "" {
				stats.Connections[i].Suspicious = true
				stats.Connections[i].SuspectReason = reason
				stats.SuspiciousCount++
			}
		}
		c.keepPermittedFlows(&stats)
		return stats
	}

	c := NewCollector("c", "", "/ws", nil)
	if got := poll(c, []string{"2.2.2.2/32"}, held); got.SuspiciousCount != 0 {
		t.Fatalf("allowlisted flow flagged: %+v", got.Connections)
	}

	removed := []string{"1.1.1.1/32"}
	got := poll(c, removed, held, fresh)
	if got.SuspiciousCount != 1 || got.Connections[0].Suspicious || !got.Connections[1].Suspicious {
		t.Fatalf("want only the new flow flagged, got %+v", got.Connections)
	}

	// Closing states keep the exemption: the flow is the same. The new flow,
	// flagged on the previous poll too, never becomes permitted.
	held.State = "TIME_WAIT"
	if got := poll(c, removed, held, fresh); got.SuspiciousCount != 1 || got.Connections[0].Suspicious {
		t.Errorf("want only the new flow flagged, got %+v", got.Connections)
	}

	// Only the allowlist flag is waived: a permitted flow flagged for another
	// reason on a later poll (its nested Docker route went away) stays flagged.
	docker := Connection{Protocol: "tcp", LocalAddr: "10.0.0.2:40003", RemoteAddr: "172.17.0.2:5432", State: "ESTABLISHED"}
	c.keepPermittedFlows(&NetworkStats{Connections: []Connection{docker}})
	flagged := docker
	flagged.Suspicious = true
	flagged.SuspectReason = "Private address (should be blocked by firewall)"
	stats := NetworkStats{Connections: []Connection{flagged}, SuspiciousCount: 1}
	c.keepPermittedFlows(&stats)
	if stats.SuspiciousCount != 1 || !stats.Connections[0].Suspicious {
		t.Errorf("RFC1918 flag on a permitted flow must stay: %+v", stats.Connections)
	}

	// A C2 port is still flagged.
	c2 := Connection{Protocol: "tcp", LocalAddr: "10.0.0.2:40002", RemoteAddr: "2.2.2.2:4444", State: "ESTABLISHED"}
	poll(c, []string{"2.2.2.2/32"}, c2)
	if got := poll(c, removed, c2); got.SuspiciousCount != 1 {
		t.Errorf("C2 port flow must stay flagged: %+v", got.Connections)
	}

	// A flow gone for one poll loses its exemption.
	poll(c, []string{"2.2.2.2/32"}, held)
	poll(c, removed)
	if got := poll(c, removed, held); got.SuspiciousCount != 1 {
		t.Errorf("reused flow after a gap must be flagged: %+v", got.Connections)
	}
}

// checkWith runs checkSuspicious with what c passes to CollectNetworkStats.
func checkWith(c *Collector, remote, proto string) string {
	conn := Connection{Protocol: proto, LocalAddr: "10.47.0.5:41000", RemoteAddr: remote, State: "ESTABLISHED"}
	return checkSuspicious(conn, c.networkMode, c.currentAllowedCIDRs(), c.permitted, c.portPermitted, c.gateway)
}

// A collector told no mode (`coi monitor`) has no gateway or permit check, so
// it must not flag private addresses.
func TestNewCollector_NoPrivateNetworkCheckByDefault(t *testing.T) {
	c := NewCollector("c", "", "", []string{})
	for _, remote := range []string{"10.47.0.1:53", "192.168.1.50:5432"} {
		if reason := checkWith(c, remote, "udp"); reason != "" {
			t.Errorf("%s: got %q, want not flagged", remote, reason)
		}
	}
}

func TestNewDaemonCollector_Wiring(t *testing.T) {
	ready := make(chan struct{})
	c := newDaemonCollector(DaemonConfig{
		NetworkMode:               config.NetworkModeRestricted,
		PermittedDestinationReady: ready,
		Gateway:                   func() string { return "10.47.0.1" },
		PermittedDestination: func(_, ip string, port int) bool {
			return ip == "192.168.1.50" && (port == 5432 || port == 8080 || port == 4444)
		},
		ExplicitPortPermit: func(_, ip string, port int) bool { return ip == "192.168.1.50" && port == 8080 },
	})
	for _, remote := range []string{"10.47.0.1:53", "192.168.1.50:5432"} {
		if reason := checkWith(c, remote, "udp"); reason != "" {
			t.Errorf("%s: got %q, want not flagged", remote, reason)
		}
	}
	if reason := checkWith(c, "192.168.1.51:5432", "udp"); !strings.Contains(reason, "Private address") {
		t.Errorf("a LAN host that is not permitted: got %q, want RFC1918", reason)
	}
	if reason := checkWith(c, "192.168.1.50:8080", "tcp"); reason != "" {
		t.Errorf("an explicitly permitted host:port: got %q, want not flagged", reason)
	}
	if reason := checkWith(c, "192.168.1.50:4444", "tcp"); !strings.Contains(reason, "Suspicious port") {
		t.Errorf("a firewall-permitted port without an explicit permit: got %q, want a C2 alert", reason)
	}
	if c.permittedReady != ready {
		t.Error("the first poll does not wait for the permit check's rules")
	}
}
