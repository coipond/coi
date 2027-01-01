package monitor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/network"
)

// fakeIncusInfo simulates the output of `incus info <container>` for PID parsing tests.
const fakeIncusInfoOutput = `Name: coi-test-1
Status: Running
Type: container
Architecture: x86_64
PID: 12345
Created: 2024/01/01 00:00 UTC`

const fakeIncusInfoOutputLowercase = `Name: coi-test-2
Status: Running
Pid: 99
Created: 2024/01/01 00:00 UTC`

const fakeIncusInfoNoPID = `Name: coi-test-3
Status: Stopped
Created: 2024/01/01 00:00 UTC`

func TestParseContainerInitPID_FromIncusInfoOutput(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		wantPID int
		wantErr bool
	}{
		{"uppercase PID key", fakeIncusInfoOutput, 12345, false},
		{"lowercase Pid key", fakeIncusInfoOutputLowercase, 99, false},
		{"no PID in output", fakeIncusInfoNoPID, 0, true},
		{"empty output", "", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pid, err := parseInitPIDFromIncusInfo(tt.output)
			if (err != nil) != tt.wantErr {
				t.Errorf("wantErr=%v got err=%v", tt.wantErr, err)
			}
			if pid != tt.wantPID {
				t.Errorf("want PID %d got %d", tt.wantPID, pid)
			}
		})
	}
}

func TestParseContainerInitPID_StrictPrefix(t *testing.T) {
	// A line containing "PID:" somewhere in the middle must NOT match.
	tricky := "  Description: has a PID: 0 in the middle\nPID: 777\n"
	pid, err := parseInitPIDFromIncusInfo(tricky)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 777 {
		t.Errorf("want 777 got %d", pid)
	}
}

func TestParseConnections_FallbackEmptyContainerIP(t *testing.T) {
	// When PID resolution fails and containerIP is empty the fallback must
	// return nil rather than all host connections.
	ctx := context.Background()
	// Use a syntactically invalid container name so Incus always errors out,
	// guaranteeing the fallback path is exercised regardless of the environment.
	conns, _, err := parseConnections(ctx, "INVALID/CONTAINER/NAME", "", newContainerScan("INVALID/CONTAINER/NAME"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(conns) != 0 {
		t.Errorf("expected empty result when containerIP is empty, got %d connections", len(conns))
	}
}

func TestParseHexIP_LittleEndian(t *testing.T) {
	// Linux /proc/net/tcp stores IPs in little-endian byte order.
	// 10.0.0.2 is encoded as 0200000A (bytes reversed).
	ip, err := parseHexIP("0200000A")
	if err != nil {
		t.Fatalf("parseHexIP error: %v", err)
	}
	if ip != "10.0.0.2" {
		t.Errorf("want 10.0.0.2 got %s", ip)
	}
}

// procNetTCPHeader is the standard header line found in /proc/net/tcp and /proc/net/udp.
const procNetTCPHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"

// procNetTCPEstabLine: 10.0.0.2:51820 -> 8.8.8.8:4444 ESTABLISHED (state 01)
// 10.0.0.2  = 0200000A (little-endian), port 51820 = CA6C
// 8.8.8.8   = 08080808 (little-endian), port 4444  = 115C
const procNetTCPEstabLine = "   0: 0200000A:CA6C 08080808:115C 01 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"

func TestParseProcNetTCP_ESTAB(t *testing.T) {
	tmp := t.TempDir()
	f := filepath.Join(tmp, "tcp")
	content := procNetTCPHeader + "\n" + procNetTCPEstabLine + "\n"
	if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	conns, err := parseProcNetTCP(f, "tcp")
	if err != nil {
		t.Fatalf("parseProcNetTCP error: %v", err)
	}
	if len(conns) != 1 {
		t.Fatalf("want 1 connection, got %d", len(conns))
	}
	c := conns[0]
	if c.Protocol != "tcp" {
		t.Errorf("protocol: want tcp got %s", c.Protocol)
	}
	if c.LocalAddr != "10.0.0.2:51820" {
		t.Errorf("local addr: want 10.0.0.2:51820 got %s", c.LocalAddr)
	}
	if c.RemoteAddr != "8.8.8.8:4444" {
		t.Errorf("remote addr: want 8.8.8.8:4444 got %s", c.RemoteAddr)
	}
	if c.State != "ESTABLISHED" {
		t.Errorf("state: want ESTABLISHED got %s", c.State)
	}
}

func TestParseProcNetTCP_UDP(t *testing.T) {
	// /proc/net/udp uses the same format as /proc/net/tcp.
	tmp := t.TempDir()
	f := filepath.Join(tmp, "udp")
	content := procNetTCPHeader + "\n" + procNetTCPEstabLine + "\n"
	if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	conns, err := parseProcNetTCP(f, "udp")
	if err != nil {
		t.Fatalf("parseProcNetTCP error: %v", err)
	}
	if len(conns) != 1 {
		t.Fatalf("want 1 connection, got %d", len(conns))
	}
	if conns[0].Protocol != "udp" {
		t.Errorf("protocol: want udp got %s", conns[0].Protocol)
	}
}

func TestCheckSuspicious_SuspiciousPort(t *testing.T) {
	conn := Connection{
		Protocol:   "tcp",
		LocalAddr:  "10.0.0.2:51820",
		RemoteAddr: "8.8.8.8:4444",
		State:      "ESTABLISHED",
	}
	reason := checkSuspicious(conn, config.NetworkModeOpen, nil, nil, nil, nil)
	if reason == "" {
		t.Error("expected port 4444 to be flagged as suspicious, got empty reason")
	}
}

func TestCheckSuspicious_MetadataEndpoint(t *testing.T) {
	conn := Connection{
		Protocol:   "tcp",
		LocalAddr:  "10.0.0.2:54321",
		RemoteAddr: "169.254.169.254:80",
		State:      "ESTABLISHED",
	}
	reason := checkSuspicious(conn, config.NetworkModeOpen, nil, nil, nil, nil)
	if reason != "Cloud metadata endpoint access" {
		t.Errorf("want 'Cloud metadata endpoint access' got %q", reason)
	}
}

func TestCheckSuspicious_LISTEN_NotFlagged(t *testing.T) {
	conn := Connection{
		Protocol:   "tcp",
		LocalAddr:  "0.0.0.0:4444",
		RemoteAddr: "0.0.0.0:0",
		State:      "LISTEN",
	}
	reason := checkSuspicious(conn, config.NetworkModeOpen, nil, nil, nil, nil)
	if reason != "" {
		t.Errorf("LISTEN state should not be flagged, got %q", reason)
	}
}

// An unconnected UDP6 socket reads as :::0.
func TestCheckSuspicious_Loopback_NotFlagged(t *testing.T) {
	for _, remote := range []string{"127.0.0.1:8080", "127.0.0.53:53", "::1:53", "0.0.0.0:80", ":::0", "::ffff:127.0.0.1:53", "127.0.0.2:8080", "127.0.1.1:5432"} {
		conn := Connection{Protocol: "udp", LocalAddr: "127.0.0.1:39386", RemoteAddr: remote, State: "ESTABLISHED"}
		if reason := checkSuspicious(conn, config.NetworkModeAllowlist, []string{"1.1.1.1/32"}, nil, nil, nil); reason != "" {
			t.Errorf("%s should not be flagged, got %q", remote, reason)
		}
	}
}

func TestCheckSuspicious_RFC1918_RestrictedMode(t *testing.T) {
	conn := Connection{
		Protocol:   "tcp",
		LocalAddr:  "10.0.0.2:51820",
		RemoteAddr: "192.168.1.1:80",
		State:      "ESTABLISHED",
	}
	// Restricted mode has no allowlist.
	reason := checkSuspicious(conn, config.NetworkModeRestricted, nil, nil, nil, nil)
	if !strings.Contains(reason, "Private address") {
		t.Errorf("RFC1918 address should be flagged in restricted mode, got %q", reason)
	}

	conn.RemoteAddr = "100.101.1.2:22" // RFC 6598 shared address space (Tailscale)
	if reason := checkSuspicious(conn, config.NetworkModeRestricted, nil, nil, nil, nil); !strings.Contains(reason, "Private address") {
		t.Errorf("100.64.0.0/10 address should be flagged in restricted mode, got %q", reason)
	}
	conn.RemoteAddr = "100.128.0.1:22"
	if reason := checkSuspicious(conn, config.NetworkModeRestricted, nil, nil, nil, nil); strings.Contains(reason, "Private address") {
		t.Errorf("100.128.0.1 is public, got %q", reason)
	}
}

func TestCheckSuspicious_RFC1918_ByMode(t *testing.T) {
	conn := Connection{Protocol: "tcp", LocalAddr: "10.0.0.2:51820", RemoteAddr: "192.168.1.1:80", State: "ESTABLISHED"}
	permitted := func(_, ip string, port int, _ bool) bool { return ip == "192.168.1.1" && port == 80 }
	for _, tc := range []struct {
		mode      config.NetworkMode
		allowed   []string
		permitted PermittedDestinationFunc
		flagged   bool
	}{
		{config.NetworkModeRestricted, nil, nil, true},
		{config.NetworkModeRestricted, nil, permitted, false},
		{config.NetworkModeAllowlist, []string{"140.82.112.3/32"}, nil, true},
		{config.NetworkModeAllowlist, []string{"140.82.112.3/32"}, permitted, false},
		{config.NetworkModeOpen, nil, nil, false},
	} {
		reason := checkSuspicious(conn, tc.mode, tc.allowed, tc.permitted, nil, nil)
		if flagged := strings.Contains(reason, "Private address"); flagged != tc.flagged {
			t.Errorf("mode %q permitted=%t: got %q, want flagged=%t", tc.mode, tc.permitted != nil, reason, tc.flagged)
		}
	}
}

// A destination the firewall permits (a [[network.hosts]] LAN service on its
// port) is neither a private-network nor an allowlist violation. The exemption is
// port-aware: another port on that host, or another private host, is still
// flagged, and the other checks (C2 ports) still apply to the permitted host.
func TestCheckSuspicious_FirewallPermittedDestination(t *testing.T) {
	allowed := []string{"140.82.112.3/32"}
	permitted := func(_, ip string, port int, _ bool) bool { return ip == "10.50.0.100" && (port == 443 || port == 4444) }
	check := func(remote string) string {
		return checkSuspicious(Connection{Protocol: "tcp", LocalAddr: "10.0.0.2:51820", RemoteAddr: remote, State: "ESTABLISHED"}, config.NetworkModeAllowlist, allowed, permitted, nil, nil)
	}
	if reason := check("10.50.0.100:443"); reason != "" {
		t.Errorf("permitted LAN service should not be flagged, got %q", reason)
	}
	if reason := check("10.50.0.100:22"); !strings.Contains(reason, "Private address") {
		t.Errorf("another port on the permitted host must still be flagged as RFC1918, got %q", reason)
	}
	if reason := check("10.50.0.101:443"); !strings.Contains(reason, "Private address") {
		t.Errorf("another private host must still be flagged, got %q", reason)
	}
	if reason := check("10.50.0.100:4444"); !strings.Contains(reason, "Suspicious port") {
		t.Errorf("a C2 port must still be flagged on a permitted host, got %q", reason)
	}
}

// A connection the host opened into the container has the host as its remote
// address; past its handshake it proves the firewall accepted it, so the permit
// check is asked with established=true and the destination is exempt. A
// SYN_SENT attempt to the same address is not.
func TestCheckSuspicious_EstablishedHostConnection(t *testing.T) {
	permitted := func(_, ip string, _ int, established bool) bool {
		return ip == "10.47.0.1" && established
	}
	for _, tc := range []struct {
		state   string
		flagged bool
	}{
		{"ESTABLISHED", false},
		{"TIME_WAIT", false},
		{"SYN_SENT", true},
	} {
		conn := Connection{Protocol: "tcp", LocalAddr: "10.47.0.5:3000", RemoteAddr: "10.47.0.1:59322", State: tc.state}
		reason := checkSuspicious(conn, config.NetworkModeRestricted, nil, permitted, nil, nil)
		if flagged := strings.Contains(reason, "Private address"); flagged != tc.flagged {
			t.Errorf("%s: got %q, want flagged=%t", tc.state, reason, tc.flagged)
		}
	}
	// firewallRejects keeps its own rule: only a SYN_SENT attempt rejects.
	est := Connection{Protocol: "tcp", LocalAddr: "10.47.0.5:3000", RemoteAddr: "10.47.0.1:59322", State: "ESTABLISHED"}
	if firewallRejects(est, permitted) {
		t.Error("an established connection is not a rejection")
	}
	sent := est
	sent.State = "SYN_SENT"
	if !firewallRejects(sent, permitted) {
		t.Error("a SYN_SENT attempt the permits do not accept is a rejection")
	}
}

// An explicit permit for host:port skips the suspicious-port check for that
// exact host:port only, in every mode.
func TestCheckSuspicious_ExplicitPortPermit(t *testing.T) {
	portPermitted := func(_, ip string, port int) bool {
		return (ip == "203.0.113.10" || ip == "192.168.1.50") && port == 8080
	}
	firewall := func(_, ip string, _ int, _ bool) bool { return ip == "192.168.1.50" || ip == "192.168.1.60" }
	for _, tc := range []struct {
		mode    config.NetworkMode
		remote  string
		flagged bool
	}{
		{config.NetworkModeRestricted, "203.0.113.10:8080", false},
		{config.NetworkModeOpen, "203.0.113.10:8080", false},
		{config.NetworkModeRestricted, "192.168.1.50:8080", false},
		{config.NetworkModeRestricted, "203.0.113.10:4444", true},
		{config.NetworkModeRestricted, "203.0.113.11:8080", true},
		{config.NetworkModeOpen, "203.0.113.11:8080", true},
		// The firewall permits it, but not on an explicit port.
		{config.NetworkModeRestricted, "192.168.1.60:8080", true},
		{config.NetworkModeAllowlist, "192.168.1.60:8080", true},
	} {
		conn := Connection{Protocol: "tcp", LocalAddr: "10.0.0.2:51820", RemoteAddr: tc.remote, State: "ESTABLISHED"}
		reason := checkSuspicious(conn, tc.mode, nil, firewall, portPermitted, nil)
		if tc.flagged != strings.Contains(reason, "Suspicious port") || (!tc.flagged && reason != "") {
			t.Errorf("mode %q %s: got %q, want flagged=%t", tc.mode, tc.remote, reason, tc.flagged)
		}
	}
}

func TestCheckSuspicious_RFC1918_OpenMode(t *testing.T) {
	conn := Connection{
		Protocol:   "tcp",
		LocalAddr:  "10.0.0.2:51820",
		RemoteAddr: "192.168.1.1:80",
		State:      "ESTABLISHED",
	}
	reason := checkSuspicious(conn, config.NetworkModeOpen, nil, nil, nil, nil)
	if reason != "" {
		t.Errorf("RFC1918 should not be flagged in open mode, got %q", reason)
	}
}

// Bound, unconnected UDP sockets are local; a connected one to a private host
// is not.
func TestCheckSuspicious_UnconnectedUDP(t *testing.T) {
	allowed := []string{"140.82.112.3/32"}
	for _, conn := range []Connection{
		{Protocol: "udp6", LocalAddr: ":::5353", RemoteAddr: ":::0", State: "CLOSE"},
		{Protocol: "udp", LocalAddr: "10.0.0.2:68", RemoteAddr: "0.0.0.0:0", State: "CLOSE"},
	} {
		if reason := checkSuspicious(conn, config.NetworkModeAllowlist, allowed, nil, nil, nil); reason != "" {
			t.Errorf("%s %s should not be flagged, got %q", conn.Protocol, conn.RemoteAddr, reason)
		}
	}
	conn := Connection{Protocol: "udp", LocalAddr: "10.0.0.2:41000", RemoteAddr: "10.0.0.5:53", State: "ESTABLISHED"}
	if reason := checkSuspicious(conn, config.NetworkModeAllowlist, allowed, nil, nil, nil); !strings.Contains(reason, "Private address") {
		t.Errorf("a connected UDP socket to a private host must still be flagged, got %q", reason)
	}
}

// The bridge gateway's DNS and DHCP ports are exempt; another port on the
// gateway, and any other private host, are still flagged.
func TestCheckSuspicious_GatewayDNSAndDHCP(t *testing.T) {
	allowed := []string{"140.82.112.3/32"}
	asked := 0
	gateway := func() string { asked++; return "10.250.0.1" }
	check := func(proto, remote string) string {
		return checkSuspicious(Connection{Protocol: proto, LocalAddr: "10.250.0.5:41000", RemoteAddr: remote, State: "ESTABLISHED"}, config.NetworkModeAllowlist, allowed, nil, nil, gateway)
	}
	for _, tc := range []struct{ proto, remote string }{
		{"udp", "10.250.0.1:53"},
		{"tcp", "10.250.0.1:53"},
		{"udp", "10.250.0.1:67"},
	} {
		if reason := check(tc.proto, tc.remote); reason != "" {
			t.Errorf("%s %s should not be flagged, got %q", tc.proto, tc.remote, reason)
		}
	}
	asked = 0
	for _, tc := range []struct{ proto, remote string }{
		{"tcp", "10.250.0.1:22"},
		{"tcp", "10.250.0.1:67"},
		{"udp", "10.250.0.9:53"},
		{"tcp", "192.168.1.1:53"},
	} {
		if reason := check(tc.proto, tc.remote); !strings.Contains(reason, "Private address") {
			t.Errorf("%s %s must still be flagged, got %q", tc.proto, tc.remote, reason)
		}
	}
	if asked != 2 {
		t.Errorf("gateway asked %d times, want 2 (port 53 only)", asked)
	}
	if reason := checkSuspicious(Connection{Protocol: "udp", LocalAddr: "10.250.0.5:41000", RemoteAddr: "10.250.0.1:53", State: "ESTABLISHED"}, config.NetworkModeAllowlist, allowed, nil, nil, nil); !strings.Contains(reason, "Private address") {
		t.Errorf("without a known gateway, gateway:53 must still be flagged, got %q", reason)
	}
	asked = 0
	if reason := checkSuspicious(Connection{Protocol: "udp", LocalAddr: "10.250.0.5:41000", RemoteAddr: "10.250.0.1:53", State: "ESTABLISHED"}, config.NetworkModeRestricted, nil, nil, nil, gateway); reason != "" || asked != 1 {
		t.Errorf("in restricted mode, gateway:53 got %q and asked the gateway %d times, want none and 1", reason, asked)
	}
	asked = 0
	if reason := checkSuspicious(Connection{Protocol: "udp", LocalAddr: "10.250.0.5:41000", RemoteAddr: "10.250.0.1:53", State: "ESTABLISHED"}, config.NetworkModeOpen, nil, nil, nil, gateway); reason != "" || asked != 0 {
		t.Errorf("in open mode, gateway:53 got %q and asked the gateway %d times, want neither", reason, asked)
	}
}

// routeTable is a container's /proc/net/route with a nested Docker bridge
// (docker0, 172.17.0.0/16) and a route through a host on it.
const routeTable = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	01003C0A	0003	0	0	1024	00000000	0	0	0
eth0	00003C0A	00000000	0001	0	0	1024	00FFFFFF	0	0	0
eth0	01003C0A	00000000	0005	0	0	1024	FFFFFFFF	0	0	0
docker0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0
docker0	0001A8C0	020011AC	0003	0	0	0	00FFFFFF	0	0	0
br-down	000012AC	00000000	0000	0	0	0	0000FFFF	0	0	0
`

func TestContainerLocalNets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "route")
	if err := os.WriteFile(path, []byte(routeTable), 0o644); err != nil {
		t.Fatal(err)
	}
	local := containerLocalNets(path)

	for ip, want := range map[string]bool{
		"172.17.0.2":   true,  // nested Docker container
		"172.17.0.1":   true,  // docker0 itself (docker-proxy source)
		"10.60.0.1":    false, // the bridge gateway, on the uplink
		"10.60.0.7":    false, // another host on the uplink subnet
		"192.168.1.10": false, // routed through a host, leaves docker0
		"172.18.0.2":   false, // route on an interface that is down
		"8.8.8.8":      false,
	} {
		if got := inNets(ip, local); got != want {
			t.Errorf("inNets(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestContainerLocalNets_NoDefaultRouteKeepsIncusNIC(t *testing.T) {
	table := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth0\t00003C0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	path := filepath.Join(t.TempDir(), "route")
	if err := os.WriteFile(path, []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	if local := containerLocalNets(path); inNets("10.60.0.7", local) {
		t.Errorf("the Incus NIC's subnet must not be local: %v", local)
	}
}

func TestContainerLocalNets_DefaultRouteInterfaceIsUplink(t *testing.T) {
	// eth0 enslaved to a bridge in the container: the uplink is br0.
	table := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"br0\t00000000\t01003C0A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"br0\t00003C0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
	path := filepath.Join(t.TempDir(), "route")
	if err := os.WriteFile(path, []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	local := containerLocalNets(path)
	if inNets("10.60.0.7", local) {
		t.Errorf("the default route's interface subnet must not be local: %v", local)
	}
	if !inNets("172.17.0.2", local) {
		t.Errorf("docker0 must be local: %v", local)
	}
}

func TestContainerLocalNets_MissingFile(t *testing.T) {
	if local := containerLocalNets(filepath.Join(t.TempDir(), "none")); local != nil {
		t.Errorf("want no networks, got %v", local)
	}
}

// nestedC2Line is a tcp table line for 10.0.0.5:40000 -> 1.2.3.4:4444
// ESTABLISHED, inode 777.
const nestedC2Line = "   0: 0500000A:9C40 04030201:115C 01 00000000:00000000 00:00000000 00000000     0        0 777 1 0000000000000000 20 4 30 10 -1\n"

const tcpTableHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

// fakeNetTables gives host pid's network namespace empty tcp6, udp and udp6
// tables and a tcp table with the given lines.
func fakeNetTables(t *testing.T, root string, pid int, tcpLines ...string) {
	t.Helper()
	fakeNetTablesIn(t, root, pid, []string{"tcp"}, tcpLines...)
}

// fakeNetTablesIn gives host pid's network namespace tcp, tcp6, udp and udp6
// tables; the ones named in filled hold the given lines, the others are empty.
func fakeNetTablesIn(t *testing.T, root string, pid int, filled []string, lines ...string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid), "net")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		table := tcpTableHeader
		if slices.Contains(filled, name) {
			table += strings.Join(lines, "")
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(table), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// shareNetns makes host pid share the network namespace of other.
func shareNetns(t *testing.T, root string, pid, other int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, strconv.Itoa(pid)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, strconv.Itoa(other), "net"), filepath.Join(root, strconv.Itoa(pid), "net")); err != nil {
		t.Fatal(err)
	}
}

func TestNestedNetnsConnectionsReadsEachOtherNetnsOnce(t *testing.T) {
	root := fakeSocketProc(t)
	main := "   0: 0500000A:9C41 08080808:01BB 01 00000000:00000000 00:00000000 00000000     0        0 555 1 0000000000000000 20 4 30 10 -1\n"
	fakeNetTables(t, root, 40, main)
	shareNetns(t, root, 41, 40)
	fakeNetTables(t, root, 42, nestedC2Line) // e.g. a Docker container
	shareNetns(t, root, 43, 42)
	// 44 exited: no /proc entry.

	conns := nestedNetnsConnections(40, []int{40, 41, 42, 43, 44})

	if len(conns) != 1 {
		t.Fatalf("got %d connections, want only the nested one once: %+v", len(conns), conns)
	}
	if conns[0].RemoteAddr != "1.2.3.4:4444" || conns[0].Inode != 777 {
		t.Errorf("got %+v, want the nested connection to 1.2.3.4:4444", conns[0])
	}
	if reason := checkSuspicious(conns[0], config.NetworkModeOpen, nil, nil, nil, nil); reason == "" {
		t.Error("nested C2-port connection not flagged")
	}
}

func TestNestedNetnsConnectionsWithoutInitNetns(t *testing.T) {
	root := fakeSocketProc(t)
	fakeNetTables(t, root, 42, nestedC2Line)
	if conns := nestedNetnsConnections(40, []int{42}); conns != nil {
		t.Errorf("got %+v, want nil when the init netns is unknown", conns)
	}
}

func TestNetnsConnectionsReadsAllTables(t *testing.T) {
	root := fakeSocketProc(t)
	if _, ok := netnsConnections(50); ok {
		t.Error("ok for a pid without tables")
	}
	fakeNetTablesIn(t, root, 50, []string{"tcp", "tcp6", "udp", "udp6"}, nestedC2Line)
	conns, ok := netnsConnections(50)
	if !ok || len(conns) != 4 {
		t.Fatalf("got %d connections (ok=%v), want one per table", len(conns), ok)
	}
	for i, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if conns[i].Protocol != proto {
			t.Errorf("connection %d protocol %q, want %q", i, conns[i].Protocol, proto)
		}
	}
}

func TestParseConnectionsReadsNestedNetnsFromCgroupWalk(t *testing.T) {
	procDir := fakeSocketProc(t)
	cgroupDir := fakeCgroupRoot(t)
	fakeDfIncus(t, "exit 1")
	fakeNetTables(t, procDir, 40)
	fakeNetTables(t, procDir, 42, nestedC2Line)
	if err := os.MkdirAll(filepath.Join(cgroupDir, "lxc.payload.c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "lxc.payload.c1", "cgroup.threads"), []byte("42\n40\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	conns, pid, err := parseConnections(t.Context(), "c1", "", newContainerScan("c1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 40 {
		t.Errorf("got pid %d, want the lowest cgroup PID 40", pid)
	}
	if len(conns) != 1 || conns[0].Inode != 777 {
		t.Errorf("got %+v, want only the nested connection", conns)
	}
}

// ownAddressLine is a tcp table line for 172.17.0.2:40000 -> 10.47.0.5:3000
// ESTABLISHED, inode 778: a nested Docker container reaching the outer
// container's own address, e.g. a published port opened through `hostname -I`.
const ownAddressLine = "   1: 020011AC:9C40 05002F0A:0BB8 01 00000000:00000000 00:00000000 00000000     0        0 778 1 0000000000000000 20 4 30 10 -1\n"

// A nested Docker connection to the outer container's own address is not
// flagged once the firewall rules are read: only the remote address is
// compared, and it is the container's own. A C2-port connection from the same
// namespace is still flagged.
func TestCollectNetworkStats_OwnAddressFromNestedNetns(t *testing.T) {
	procDir := fakeSocketProc(t)
	cgroupDir := fakeCgroupRoot(t)
	fakeDfIncus(t, "exit 1")
	fakeNetTables(t, procDir, 40)
	fakeNetTables(t, procDir, 42, nestedC2Line, ownAddressLine)
	if err := os.MkdirAll(filepath.Join(cgroupDir, "lxc.payload.c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "lxc.payload.c1", "cgroup.threads"), []byte("42\n40\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	release := slowNftSudo(t, forwardChain(privateDaddr+`, {"reject": null}`))
	release()
	permits := network.NewEgressPermits("10.47.0.5", nil, nil)
	permits.Refresh()

	stats, err := collectNetworkStats(t.Context(), "c1", "10.47.0.5", newContainerScan("c1"),
		config.NetworkModeRestricted, nil, permits.Permits, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(stats.Connections) != 2 {
		t.Fatalf("want both nested connections, got %+v", stats.Connections)
	}
	if stats.SuspiciousCount != 1 {
		t.Fatalf("want only the C2-port connection flagged, got %+v", stats.Connections)
	}
	for _, c := range stats.Connections {
		if c.RemoteAddr == "10.47.0.5:3000" && c.Suspicious {
			t.Errorf("the own-address connection must not be flagged: %+v", c)
		}
	}
}

func TestParseConnectionsReadsNetnsOfNonLeaderThread(t *testing.T) {
	procDir := fakeSocketProc(t)
	cgroupDir := fakeCgroupRoot(t)
	fakeDfIncus(t, "exit 1")
	fakeNetTables(t, procDir, 40)
	// 41 is a thread of 40 in another network namespace (unshare or setns
	// by that thread alone); 42 is a thread of 40 in its namespace; 43
	// exited after the cgroup was read.
	fakeNetTables(t, procDir, 41, nestedC2Line)
	shareNetns(t, procDir, 42, 40)
	if err := os.MkdirAll(filepath.Join(cgroupDir, "lxc.payload.c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "lxc.payload.c1", "cgroup.procs"), []byte("40\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "lxc.payload.c1", "cgroup.threads"), []byte("40\n41\n42\n43\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	conns, pid, err := parseConnections(t.Context(), "c1", "", newContainerScan("c1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 40 {
		t.Errorf("got pid %d, want 40", pid)
	}
	if len(conns) != 1 || conns[0].Inode != 777 {
		t.Errorf("got %+v, want only the connection of thread 41's namespace", conns)
	}
}

func TestParseConnectionsReadsNetnsJoinedBySetns(t *testing.T) {
	procDir := fakeSocketProc(t)
	cgroupDir := fakeCgroupRoot(t)
	fakeDfIncus(t, "exit 1")
	fakeNetTables(t, procDir, 40)
	// 50 made a namespace and joined back the container's one with setns;
	// its threads 51 and 52 joined the new one with setns. It is read once.
	shareNetns(t, procDir, 50, 40)
	fakeNetTables(t, procDir, 51, nestedC2Line)
	shareNetns(t, procDir, 52, 51)
	if err := os.MkdirAll(filepath.Join(cgroupDir, "lxc.payload.c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "lxc.payload.c1", "cgroup.threads"), []byte("40\n50\n51\n52\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	conns, _, err := parseConnections(t.Context(), "c1", "", newContainerScan("c1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(conns) != 1 || conns[0].Inode != 777 {
		t.Errorf("got %+v, want the joined namespace's connection once", conns)
	}
}

func TestParseConnectionsReadsNestedNetnsOnIncusFallback(t *testing.T) {
	procDir := fakeSocketProc(t)
	cgroupDir := fakeCgroupRoot(t)
	fakeDfIncus(t, `echo "PID: 40"`)
	fakeNetTables(t, procDir, 40)
	fakeNetTables(t, procDir, 42, nestedC2Line)
	// A layout outside the well-known paths.
	initScope := filepath.Join(cgroupDir, "machine.slice", "c1", "init.scope")
	if err := os.MkdirAll(initScope, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(initScope, "cgroup.threads"), []byte("40\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "machine.slice", "c1", "cgroup.threads"), []byte("42\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procDir, "40", "cgroup"), []byte("0::/machine.slice/c1/init.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	conns, pid, err := parseConnections(t.Context(), "c1", "", newContainerScan("c1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 40 {
		t.Errorf("got pid %d, want 40 from incus info", pid)
	}
	if len(conns) != 1 || conns[0].Inode != 777 {
		t.Errorf("got %+v, want only the nested connection from the init PID's cgroup", conns)
	}
}

// hiddenC2Line is a udp table line for 10.0.0.5:40001 -> 1.2.3.4:1234,
// inode 888.
const hiddenC2Line = "   1: 0500000A:9C41 04030201:04D2 01 00000000:00000000 00:00000000 00000000     0        0 888 2 0000000000000000 0\n"

// fakeHiddenNetnsCgroup gives container c1 the single task 40 with empty
// network tables.
func fakeHiddenNetnsCgroup(t *testing.T) {
	t.Helper()
	procDir := fakeSocketProc(t)
	cgroupDir := fakeCgroupRoot(t)
	fakeNetTables(t, procDir, 40)
	if err := os.MkdirAll(filepath.Join(cgroupDir, "lxc.payload.c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "lxc.payload.c1", "cgroup.threads"), []byte("40\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseConnectionsReadsHiddenNetnsFromContainer(t *testing.T) {
	fakeHiddenNetnsCgroup(t)
	logPath := fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf '== udp\n`+tcpTableHeader+hiddenC2Line+`== tcp\n`+tcpTableHeader+`' ;;`)

	conns, pid, err := parseConnections(t.Context(), "c1", "", newContainerScan("c1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 40 {
		t.Errorf("got pid %d, want 40", pid)
	}
	if len(conns) != 1 || conns[0].Protocol != "udp" || conns[0].RemoteAddr != "1.2.3.4:1234" || conns[0].Inode != 888 {
		t.Fatalf("got %+v, want the hidden namespace's udp socket", conns)
	}
	if reason := checkSuspicious(conns[0], config.NetworkModeOpen, nil, nil, nil, nil); reason == "" {
		t.Error("hidden C2-port socket not flagged")
	}
	calls, _ := os.ReadFile(logPath)
	if n := strings.Count(string(calls), "exec c1 -- sh -c"); n != 1 {
		t.Errorf("got %d incus execs, want one per poll: %q", n, calls)
	}
}

func TestParseConnectionsCountsHiddenNetnsSocketSeenHostSideOnce(t *testing.T) {
	fakeHiddenNetnsCgroup(t)
	// The host reads the uid in the init user namespace, the container exec
	// in the container's.
	hostLine := strings.Replace(hiddenC2Line, "00000000     0        0 888", "00000000 1000000        0 888", 1)
	fakeNetTablesIn(t, procRoot, 40, []string{"udp"}, hostLine)
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf '== udp\n`+hiddenC2Line+`' ;;`)

	conns, _, err := parseConnections(t.Context(), "c1", "", newContainerScan("c1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(conns) != 1 || conns[0].Inode != 888 || conns[0].UID != 1000000 {
		t.Errorf("got %+v, want the host-side socket once", conns)
	}
}

func TestParseConnectionsKeepsThreadNetnsWhenContainerExecFails(t *testing.T) {
	fakeHiddenNetnsCgroup(t)
	fakeNetTables(t, procRoot, 40, nestedC2Line)
	for name, arm := range map[string]string{
		"exec error":     `*"exec c1 -- sh -c"*) echo 'Error: Instance not found' >&2; exit 1 ;;`,
		"container gone": `*"exec c1 -- sh -c"*) echo 'Error: Instance is not running' >&2; exit 1 ;;`,
		"exec killed":    `*"exec c1 -- sh -c"*) printf '== udp\n` + hiddenC2Line + `'; exit 137 ;;`,
	} {
		t.Run(name, func(t *testing.T) {
			fakePauseIncus(t, arm)
			conns, pid, err := parseConnections(t.Context(), "c1", "", newContainerScan("c1"))
			if err != nil || pid != 40 {
				t.Fatalf("got pid %d, err %v, want 40 and no error", pid, err)
			}
			if len(conns) != 1 || conns[0].Inode != 777 {
				t.Errorf("got %+v, want the host-side connection only", conns)
			}
		})
	}
}

func TestParseNetTableSections(t *testing.T) {
	output := hiddenC2Line + // before any section
		"== fds\n/proc/7/fd/0 TCP\n" +
		"== tcp\n" + tcpTableHeader + nestedC2Line +
		"== unix\n" + hiddenC2Line +
		"== udp\n" + tcpTableHeader + "garbage line\n" + hiddenC2Line
	conns := parseNetTableSections(output)
	if len(conns) != 2 {
		t.Fatalf("got %+v, want the tcp and the udp socket", conns)
	}
	if conns[0].Protocol != "tcp" || conns[0].Inode != 777 || conns[1].Protocol != "udp" || conns[1].Inode != 888 {
		t.Errorf("got %+v, want tcp inode 777 then udp inode 888", conns)
	}
}

func TestAppendNewConnectionsKeepsEachTimeWaitSocket(t *testing.T) {
	timeWait := Connection{Protocol: "tcp", LocalAddr: "10.0.0.5:40000", RemoteAddr: "1.2.3.4:443", State: "TIME_WAIT"}
	other := timeWait
	other.LocalAddr = "10.0.0.5:40001"
	if got := appendNewConnections([]Connection{timeWait}, []Connection{other}); len(got) != 2 {
		t.Errorf("got %+v, want both inode-0 sockets", got)
	}
}

// hiddenNetnsHolder holds, from a new user namespace, a UDP socket in a
// network namespace no thread is in: it opens unbound sockets first (fds the
// script must get through), binds the socket in a new namespace and returns
// with setns. A thread stays in a third namespace with its own socket, and
// another closes and reopens the lowest fds. It prints the inodes of the
// hidden and the thread's socket.
const hiddenNetnsHolder = `
import os
import resource
import sys
import threading
import time
from socket import AF_INET, SOCK_DGRAM, socket

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
churn = [os.open("/dev/null", os.O_RDONLY) for _ in range(50)]
slow = [socket(AF_INET, SOCK_DGRAM) for _ in range(min(2000, hard - 64))]
own = os.open("/proc/self/ns/net", os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
hidden = socket(AF_INET, SOCK_DGRAM)
hidden.bind(("0.0.0.0", 1234))
os.setns(own, os.CLONE_NEWNET)
ready = threading.Event()
inodes = []


def thread():
    os.unshare(os.CLONE_NEWNET)
    s = socket(AF_INET, SOCK_DGRAM)
    s.bind(("0.0.0.0", 4321))
    inodes.append(os.fstat(s.fileno()).st_ino)
    ready.set()
    time.sleep(60)


def reopen():
    while True:
        for fd in churn:
            os.close(fd)
        for fd in churn:
            os.open("/dev/null", os.O_RDONLY)


threading.Thread(target=thread, daemon=True).start()
ready.wait()
threading.Thread(target=reopen, daemon=True).start()
print(os.fstat(hidden.fileno()).st_ino, inodes[0], flush=True)
sys.stdin.read()
`

func TestHiddenNetnsScriptReadsNamespaceNoThreadIsIn(t *testing.T) {
	if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
		t.Skipf("no user namespaces: %v", err)
	}
	checkHiddenNetnsScript(t, []string{"unshare", "-Urn"}, nil)
}

// hiddenNetnsHolderProc starts hiddenNetnsHolder behind the argv prefix
// holderVia (it needs a user namespace of its own, or root) and returns the two
// inodes it prints with a func that runs a scan script behind scanVia (rights
// over the holder's fds) and gives its output.
func hiddenNetnsHolderProc(t *testing.T, holderVia, scanVia []string) (uint64, uint64, func(string) string) {
	t.Helper()
	holder := exec.Command(holderVia[0], append(holderVia[1:], "python3", "-c", hiddenNetnsHolder)...)
	in, err := holder.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); _ = holder.Wait() })
	var hiddenInode, threadInode uint64
	if _, err := fmt.Fscan(out, &hiddenInode, &threadInode); err != nil {
		t.Fatalf("holder: %v", err)
	}
	return hiddenInode, threadInode, func(script string) string {
		scanArgs := append(slices.Clone(scanVia), "python3", "-")
		scan := exec.Command(scanArgs[0], scanArgs[1:]...)
		scan.Stdin = strings.NewReader(script)
		output, err := scan.Output()
		if err != nil {
			t.Fatalf("script: %v", err)
		}
		return string(output)
	}
}

// checkHiddenNetnsScript runs hiddenNetnsHolder behind the argv prefix
// holderVia (it needs a user namespace of its own, or root) and the script
// behind scanVia (rights over the holder's fds), and checks ten scans.
func checkHiddenNetnsScript(t *testing.T, holderVia, scanVia []string) {
	t.Helper()
	hiddenInode, threadInode, run := hiddenNetnsHolderProc(t, holderVia, scanVia)

	for range 10 {
		start := time.Now()
		output := run(containerScanScript)
		if elapsed := time.Since(start); elapsed > containerScanTimeout/2 {
			t.Errorf("took %v past the unbound sockets, want well under containerScanTimeout", elapsed)
		}
		var inodes []uint64
		for _, c := range parseNetTableSections(output) {
			inodes = append(inodes, c.Inode)
		}
		if !slices.Contains(inodes, hiddenInode) {
			t.Fatalf("got inodes %v, want the hidden socket %d on every scan while fds churn", inodes, hiddenInode)
		}
		if slices.Contains(inodes, threadInode) {
			t.Fatalf("got inodes %v, want no socket of the thread's namespace %d", inodes, threadInode)
		}
	}
}
