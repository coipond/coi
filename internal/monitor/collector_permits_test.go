package monitor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/network"
)

// slowNftSudo puts a `sudo` on PATH that answers
// `nft -j list chain ip coi forward` with chain once release is called (at the
// latest when the test ends), reports the input chain as missing, and fails
// every other call.
func slowNftSudo(t *testing.T, chain string) (release func()) {
	t.Helper()
	dir := t.TempDir()
	gate := filepath.Join(dir, "release")
	chainPath := filepath.Join(dir, "chain.json")
	if err := os.WriteFile(chainPath, []byte(chain), 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`#!/bin/sh
while [ ! -e %q ]; do sleep 0.01; done
case "$*" in
"-n nft -j list chain ip coi forward") cat %q ;;
"-n nft -j list chain ip coi input") echo "No such file or directory (cannot find specified path)" >&2; exit 1 ;;
*) exit 1 ;;
esac
`, gate, chainPath)
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := network.SudoEnabled()
	network.SetSudoAllowed(true)
	t.Cleanup(func() { network.SetSudoAllowed(prev) })
	release = func() {
		if err := os.WriteFile(gate, nil, 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(release)
	return release
}

// forwardChain is an `nft -j list chain ip coi forward` listing of rules for
// container 10.47.0.5.
func forwardChain(rules ...string) string {
	out := `{"nftables": [{"chain": {"family": "ip", "table": "coi", "name": "forward", "handle": 1}}`
	for _, r := range rules {
		out += `, {"rule": {"family": "ip", "table": "coi", "chain": "forward", "handle": 2, "comment": "coi-10.47.0.5", "expr": [` +
			`{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.47.0.5"}}, ` + r + `]}}`
	}
	return out + "]}"
}

const (
	gatewayDaddr = `{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "10.47.0.1"}}`
	privateDaddr = `{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 8}}}}`
	dhcpDport    = `{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": {"set": [67, 68]}}}`
)

// At session start the firewall rules are still being read in the
// background. The first poll waits for that read, so a gateway port the
// firewall accepts, other than DNS and DHCP's 53/67, is not flagged.
func TestCollector_FirstPollWaitsForPermits(t *testing.T) {
	for _, tc := range []struct {
		mode    config.NetworkMode
		chain   string
		allowed []string
		proto   string
		port    int
	}{
		// Restricted mode accepts every port on the gateway.
		{config.NetworkModeRestricted, forwardChain(gatewayDaddr+`, {"accept": null}`, privateDaddr+`, {"reject": null}`), nil, "tcp", 3000},
		// Allowlist mode accepts DHCP, udp 67 and 68, on the gateway.
		{config.NetworkModeAllowlist, forwardChain(gatewayDaddr+`, `+dhcpDport+`, {"accept": null}`, privateDaddr+`, {"reject": null}`), []string{"255.255.255.255/32"}, "udp", 68},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			release := slowNftSudo(t, tc.chain)
			permits := network.NewEgressPermits("10.47.0.5", nil, nil)
			permits.Start(t.Context(), time.Hour)

			c := NewCollector("c", "", "/ws", tc.allowed)
			c.SetNetworkMode(tc.mode)
			c.SetPermittedDestination(permits.Permits)
			c.SetPermittedDestinationReady(permits.Ready())
			c.SetGateway(func() string { return "10.47.0.1" })

			gatewayPort := fmt.Sprintf("10.47.0.1:%d", tc.port)
			if reason := checkWith(c, gatewayPort, tc.proto); !strings.Contains(reason, "Private address") {
				t.Fatalf("before the rules are read: got %q, want the configured hosts to flag the gateway port", reason)
			}

			time.AfterFunc(100*time.Millisecond, release)
			if err := c.awaitPermits(t.Context()); err != nil {
				t.Fatal(err)
			}
			if reason := checkWith(c, gatewayPort, tc.proto); reason != "" {
				t.Errorf("gateway %s %s: got %q, want not flagged", tc.proto, gatewayPort, reason)
			}
			if reason := checkWith(c, "10.47.0.9:3000", tc.proto); !strings.Contains(reason, "Private address") {
				t.Errorf("a LAN host the firewall rejects: got %q, want RFC1918", reason)
			}
		})
	}
}

// A connection to the container's own address never leaves the container, so
// once the firewall rules are read it is not flagged as a private address or an
// allowlist violation, in every enforcing mode. A suspicious port on it is
// still flagged, other private addresses stay flagged, and before the first
// read the own address is flagged too.
func TestDaemonCollector_OwnAddress(t *testing.T) {
	chain := forwardChain(privateDaddr + `, {"reject": null}`)
	for _, tc := range []struct {
		name    string
		mode    config.NetworkMode
		allowed []string
	}{
		{name: "restricted", mode: config.NetworkModeRestricted},
		{name: "allowlist", mode: config.NetworkModeAllowlist, allowed: []string{"255.255.255.255/32"}},
		{name: "no mode", allowed: []string{"255.255.255.255/32"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := slowNftSudo(t, chain)
			permits := network.NewEgressPermits("10.47.0.5", nil, nil)
			c := NewDaemonCollector(DaemonConfig{
				NetworkMode:          tc.mode,
				AllowedCIDRs:         tc.allowed,
				PermittedDestination: permits.Permits,
			})
			if reason := checkWith(c, "10.47.0.5:3000", "tcp"); !strings.Contains(reason, "Private address") {
				t.Fatalf("before the rules are read: got %q, want the own address flagged", reason)
			}
			release()
			permits.Refresh()
			for _, proto := range []string{"tcp", "udp", "tcp6"} {
				if reason := checkWith(c, "10.47.0.5:3000", proto); reason != "" {
					t.Errorf("%s to the own address: got %q, want not flagged", proto, reason)
				}
			}
			for _, remote := range []string{"10.47.0.9:3000", "10.47.0.50:3000"} {
				if reason := checkWith(c, remote, "tcp"); !strings.Contains(reason, "Private address") {
					t.Errorf("%s: got %q, want the private address flagged", remote, reason)
				}
			}
			for _, port := range []int{8080, 4444} {
				if reason := checkWith(c, fmt.Sprintf("10.47.0.5:%d", port), "tcp"); !strings.Contains(reason, "Suspicious port") {
					t.Errorf("own address port %d: got %q, want the suspicious port flagged", port, reason)
				}
			}
		})
	}

	// No permit check (the container IP unknown): the own address is flagged.
	c := NewDaemonCollector(DaemonConfig{NetworkMode: config.NetworkModeRestricted})
	if reason := checkWith(c, "10.47.0.5:3000", "tcp"); !strings.Contains(reason, "Private address") {
		t.Errorf("without a permit check: got %q, want the own address flagged", reason)
	}
}

// A suspicious port on the container's own address rates as a connection the
// firewall accepts: the firewall does not reject it, so over udp it rates HIGH,
// as over tcp, not the WARNING a firewall-rejected udp socket gets. Pinned
// pending the call on exempting the own address from the suspicious-port check
// the way loopback and docker0 are exempt.
func TestDaemonCollector_OwnAddressSuspiciousPortLevel(t *testing.T) {
	chain := forwardChain(privateDaddr + `, {"reject": null}`)
	release := slowNftSudo(t, chain)
	permits := network.NewEgressPermits("10.47.0.5", nil, nil)
	c := NewDaemonCollector(DaemonConfig{
		NetworkMode:          config.NetworkModeRestricted,
		PermittedDestination: permits.Permits,
	})
	release()
	permits.Refresh()

	d := NewDetector(0, 0)
	for _, proto := range []string{"tcp", "udp"} {
		conn := Connection{Protocol: proto, LocalAddr: "10.47.0.5:41000", RemoteAddr: "10.47.0.5:8080", State: "ESTABLISHED"}
		conn.SuspectReason = checkSuspicious(conn, config.NetworkModeRestricted, nil, c.permitted, c.portPermitted, c.gateway)
		if !strings.Contains(conn.SuspectReason, "Suspicious port") {
			t.Fatalf("%s: got %q, want the suspicious port flagged", proto, conn.SuspectReason)
		}
		conn.Suspicious = true
		conn.FirewallRejected = firewallRejects(conn, c.permitted)
		threats := d.Analyze(MonitorSnapshot{Timestamp: time.Now(), Network: NetworkStats{Connections: []Connection{conn}}})
		if len(threats) != 1 {
			t.Fatalf("%s: got %d threats, want 1", proto, len(threats))
		}
		if threats[0].Level != ThreatLevelHigh {
			t.Errorf("%s to the own address on port 8080: got %s, want %s", proto, threats[0].Level, ThreatLevelHigh)
		}
	}
}

// A first rule read that never finishes holds the first poll back at most
// permitsReadyTimeout; later polls do not wait.
func TestCollector_AwaitPermitsTimeout(t *testing.T) {
	prev := permitsReadyTimeout
	permitsReadyTimeout = 50 * time.Millisecond
	t.Cleanup(func() { permitsReadyTimeout = prev })

	c := NewCollector("c", "", "/ws", nil)
	c.SetPermittedDestinationReady(make(chan struct{}))
	start := time.Now()
	if err := c.awaitPermits(t.Context()); err == nil || !strings.Contains(err.Error(), "not read after") {
		t.Fatalf("got %v, want a timeout error", err)
	}
	if elapsed := time.Since(start); elapsed < permitsReadyTimeout || elapsed > 5*time.Second {
		t.Fatalf("waited %s, want about %s", elapsed, permitsReadyTimeout)
	}
	start = time.Now()
	if err := c.awaitPermits(t.Context()); err != nil {
		t.Fatalf("second poll: %v", err)
	}
	if elapsed := time.Since(start); elapsed > permitsReadyTimeout {
		t.Fatalf("second poll waited %s", elapsed)
	}
}

// No permit check (open mode) or wait (one-shot coi monitor), or a stopped
// monitor: no wait.
func TestCollector_AwaitPermitsNoWait(t *testing.T) {
	c := NewCollector("c", "", "/ws", nil)
	if err := c.awaitPermits(t.Context()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.SetPermittedDestinationReady(make(chan struct{}))
	start := time.Now()
	if err := c.awaitPermits(ctx); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("a stopped monitor waited %s", elapsed)
	}
}

// A poll whose wait timed out says so in the snapshot errors (session log).
func TestCollector_CollectReportsPermitsTimeout(t *testing.T) {
	prev := permitsReadyTimeout
	permitsReadyTimeout = 50 * time.Millisecond
	t.Cleanup(func() { permitsReadyTimeout = prev })
	t.Setenv("PATH", t.TempDir())

	c := NewCollector("c", "", "", nil)
	c.SetPermittedDestinationReady(make(chan struct{}))
	snapshot, err := c.Collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range snapshot.Errors {
		if strings.HasPrefix(e, "network: firewall rules not read after") {
			return
		}
	}
	t.Fatalf("no permit timeout in snapshot errors: %q", snapshot.Errors)
}
