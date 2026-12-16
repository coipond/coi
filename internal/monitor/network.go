package monitor

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// CollectNetworkStats collects network statistics and flags suspicious
// connections. It attempts to read /proc/<container-init-pid>/net/tcp[6] from
// the host so the data is scoped to the container's network namespace, plus
// the tables of the network namespace of every other thread in the container
// (nested Docker, unshare -n, setns) and of each namespace only a socket keeps
// alive (read from inside the container). If PID resolution or the namespaced
// reads fail, it falls back to host /proc/net/tcp[6] filtered by containerIP
// (best-effort; requires a non-empty containerIP to avoid returning all host
// connections).
func CollectNetworkStats(ctx context.Context, containerName, containerIP string, mode config.NetworkMode, allowedCIDRs []string, permitted, portPermitted PermittedDestinationFunc, gateway func() string) (NetworkStats, error) {
	connections, pid, err := parseConnections(ctx, containerName, containerIP)
	if err != nil {
		return NetworkStats{}, err
	}

	// Flag suspicious connections
	suspicious := 0
	var local []*net.IPNet
	localRead := false
	for i := range connections {
		reason := checkSuspicious(connections[i], mode, allowedCIDRs, permitted, portPermitted, gateway)
		if reason != "" && pid > 0 {
			if !localRead {
				local = containerLocalNets(fmt.Sprintf("/proc/%d/net/route", pid))
				localRead = true
			}
			if inNets(extractIP(connections[i].RemoteAddr), local) {
				reason = ""
			}
		}
		if reason != "" {
			connections[i].Suspicious = true
			connections[i].SuspectReason = reason
			connections[i].FirewallRejected = firewallRejects(connections[i], permitted)
			suspicious++
		}
	}

	return NetworkStats{
		ActiveConnections: len(connections),
		Connections:       connections,
		SuspiciousCount:   suspicious,
	}, nil
}

// parseConnections reads the container's /proc/net/tcp[6] via the host-side
// namespaced path /proc/<container-init-pid>/net/tcp[6], plus the tables of
// the network namespace of every other thread in the container, and the
// sockets of namespaces no thread is in (readHiddenNetnsConnections). Falls
// back to the host's /proc/net/tcp + containerIP filter when PID resolution
// fails or when the namespaced paths cannot be read. The returned PID is the
// one whose namespaced paths were read, or 0 for the host fallback.
func parseConnections(ctx context.Context, containerName, containerIP string) ([]Connection, int, error) {
	pid, tids, pidErr := containerTaskIDs(ctx, containerName, cgroupThreads)
	if pidErr != nil && ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}

	if pid > 0 {
		// Prefer namespaced paths scoped to the container's network namespace.
		if connections, ok := netnsConnections(pid); ok {
			if tids == nil {
				tids = pidCgroupTaskIDs(pid, cgroupThreads)
			}
			connections = append(connections, nestedNetnsConnections(pid, tids)...)
			hidden := readHiddenNetnsConnections(ctx, containerName)
			return appendNewConnections(connections, hidden), pid, nil
		}
		// Namespaced paths unreadable — fall through to host fallback below.
	}

	// Fallback: host /proc/net/tcp[6] filtered by containerIP.
	// Require containerIP to avoid returning all host connections.
	if containerIP == "" {
		return nil, 0, nil
	}

	var connections []Connection

	tcp4Conns, err := parseProcNetTCP("/proc/net/tcp", "tcp")
	if err == nil {
		connections = append(connections, tcp4Conns...)
	}

	tcp6Conns, err := parseProcNetTCP("/proc/net/tcp6", "tcp6")
	if err == nil {
		connections = append(connections, tcp6Conns...)
	}

	udpConns, err := parseProcNetTCP("/proc/net/udp", "udp")
	if err == nil {
		connections = append(connections, udpConns...)
	}

	udp6Conns, err := parseProcNetTCP("/proc/net/udp6", "udp6")
	if err == nil {
		connections = append(connections, udp6Conns...)
	}

	filtered := make([]Connection, 0, len(connections))
	for _, conn := range connections {
		if strings.HasPrefix(conn.LocalAddr, containerIP+":") {
			filtered = append(filtered, conn)
		}
	}
	return filtered, 0, nil
}

// netnsKey identifies the network namespace of host pid without ptrace
// rights: /proc/<pid>/net/tcp has one inode per namespace.
func netnsKey(pid int) (uint64, bool) {
	var st unix.Stat_t
	if err := unix.Stat(fmt.Sprintf("%s/%d/net/tcp", procRoot, pid), &st); err != nil {
		return 0, false
	}
	return st.Ino, true
}

// netnsConnections reads the tcp, tcp6, udp and udp6 tables of the network
// namespace of host pid. ok is false when none of them could be read.
func netnsConnections(pid int) (connections []Connection, ok bool) {
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		conns, err := parseProcNetTCP(fmt.Sprintf("%s/%d/net/%s", procRoot, pid, table), table)
		if err == nil {
			connections = append(connections, conns...)
			ok = true
		}
	}
	return connections, ok
}

// nestedNetnsConnections reads the tables of each network namespace of tids
// (nested Docker, unshare -n, setns) other than the one of initPID, once per
// namespace. /proc/<tid>/net is the namespace of that thread, while
// /proc/<pid>/net is only the one of the thread group leader. A thread whose
// namespace cannot be identified (it exited) is skipped.
func nestedNetnsConnections(initPID int, tids []int) []Connection {
	initKey, ok := netnsKey(initPID)
	if !ok {
		return nil
	}
	seen := map[uint64]bool{initKey: true}
	var connections []Connection
	for _, tid := range tids {
		key, ok := netnsKey(tid)
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		conns, _ := netnsConnections(tid)
		connections = append(connections, conns...)
	}
	return connections
}

// hiddenNetnsScript is a python3 script that prints, after a "== <table>" line
// each, the tcp, tcp6, udp and udp6 tables of every network namespace that no
// thread is in but a socket keeps alive (a process opened the socket, then
// returned with setns). It finds the namespace of each socket fd in-process
// (pidfd_getfd, then the SIOCGSKNS ioctl), so its cost does not grow with a
// fork per socket.
const hiddenNetnsScript = `import ctypes
import fcntl
import os
import sys

SIOCGSKNS = 0x894C
SYS_PIDFD_GETFD = 438
libc = ctypes.CDLL(None, use_errno=True)

pids = [p for p in os.listdir("/proc") if p.isdigit()]
inside = set()
for pid in pids:
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except OSError:
        continue
    for tid in tids:
        try:
            inside.add(os.stat(f"/proc/{pid}/task/{tid}/ns/net").st_ino)
        except OSError:
            pass

read = set(inside)
for pid in pids:
    try:
        fds = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        continue
    pidfd = -1
    for fd in fds:
        try:
            if not os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:"):
                continue
        except OSError:
            continue
        if pidfd < 0:
            try:
                pidfd = os.pidfd_open(int(pid))
            except OSError:
                break
        local = libc.syscall(SYS_PIDFD_GETFD, pidfd, int(fd), 0)
        if local < 0:
            continue
        try:
            ns = fcntl.ioctl(local, SIOCGSKNS)
        except OSError:
            continue
        finally:
            os.close(local)
        try:
            ino = os.fstat(ns).st_ino
            if ino in read:
                continue
            read.add(ino)
            os.setns(ns, os.CLONE_NEWNET)
            for table in ("tcp", "tcp6", "udp", "udp6"):
                sys.stdout.write("== " + table + "\n")
                try:
                    with open(f"/proc/thread-self/net/{table}") as f:
                        sys.stdout.write(f.read())
                except OSError:
                    pass
        finally:
            os.close(ns)
    if pidfd >= 0:
        os.close(pidfd)
`

// readHiddenNetnsConnections returns the sockets of the network namespaces no
// thread of the container is in, read with one incus exec of the container's
// python3 (the script goes on stdin): the host may not read the fds of the
// container's processes (no CAP_SYS_PTRACE over its uids). The container's own
// python3 runs it, so root in the container can blind it; an exec error or
// timeout gives none.
func readHiddenNetnsConnections(ctx context.Context, containerName string) []Connection {
	ctx, cancel := context.WithTimeout(ctx, fdScanTimeout)
	defer cancel()
	output, err := container.IncusOutputInputContext(ctx, strings.NewReader(hiddenNetnsScript), "exec", containerName, "--", "python3", "-")
	if err != nil {
		return nil
	}
	return parseNetTableSections(output)
}

// parseNetTableSections parses hiddenNetnsScript output: socket lines after a
// "== <table>" line, for the tcp, tcp6, udp and udp6 tables only.
func parseNetTableSections(output string) []Connection {
	var connections []Connection
	protocol := ""
	for _, line := range strings.Split(output, "\n") {
		if table, ok := strings.CutPrefix(line, "== "); ok {
			protocol = ""
			if slices.Contains([]string{"tcp", "tcp6", "udp", "udp6"}, table) {
				protocol = table
			}
			continue
		}
		if protocol == "" {
			continue
		}
		if conn, ok := parseNetTableLine(line, protocol); ok {
			connections = append(connections, conn)
		}
	}
	return connections
}

// appendNewConnections appends to connections each socket of extra whose
// inode is not in it yet (inode 0, a socket in TIME_WAIT, is always appended).
// The other fields can differ for one socket: the uid column is in the reader's
// user namespace.
func appendNewConnections(connections, extra []Connection) []Connection {
	type key struct {
		protocol string
		inode    uint64
	}
	seen := make(map[key]bool, len(connections))
	for _, c := range connections {
		seen[key{c.Protocol, c.Inode}] = true
	}
	for _, c := range extra {
		k := key{c.Protocol, c.Inode}
		if c.Inode == 0 || !seen[k] {
			seen[k] = true
			connections = append(connections, c)
		}
	}
	return connections
}

// containerLocalNets returns the IPv4 networks that a /proc/<pid>/net/route
// table sends straight to an interface inside the container (a nested Docker
// bridge), so traffic to them never leaves it. The Incus NIC (eth0) and any
// interface with a default route are its uplink and are left out: hosts on the
// uplink subnet are outside the container. Errors give no networks.
func containerLocalNets(path string) []*net.IPNet {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	type route struct {
		iface string
		net   *net.IPNet
	}
	var direct []route
	uplink := map[string]bool{"lo": true, "eth0": true}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&unix.RTF_UP == 0 {
			continue
		}
		dest, err := parseHexIP(fields[1])
		if err != nil {
			continue
		}
		mask, err := parseHexIP(fields[7])
		if err != nil {
			continue
		}
		ipNet := &net.IPNet{IP: net.ParseIP(dest).To4(), Mask: net.IPMask(net.ParseIP(mask).To4())}
		if ones, _ := ipNet.Mask.Size(); ones == 0 {
			uplink[fields[0]] = true
			continue
		}
		if flags&unix.RTF_GATEWAY == 0 {
			direct = append(direct, route{iface: fields[0], net: ipNet})
		}
	}

	var local []*net.IPNet
	for _, r := range direct {
		if !uplink[r.iface] {
			local = append(local, r.net)
		}
	}
	return local
}

// inNets reports whether ipStr is in one of nets.
func inNets(ipStr string, nets []*net.IPNet) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// parseProcNetTCP parses /proc/net/tcp or /proc/net/tcp6
func parseProcNetTCP(path, protocol string) ([]Connection, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var connections []Connection
	scanner := bufio.NewScanner(file)

	// Skip header line
	scanner.Scan()

	for scanner.Scan() {
		if conn, ok := parseNetTableLine(scanner.Text(), protocol); ok {
			connections = append(connections, conn)
		}
	}

	return connections, scanner.Err()
}

// parseNetTableLine parses one socket line of a /proc/net/{tcp,tcp6,udp,udp6}
// table. ok is false for a header or malformed line.
func parseNetTableLine(line, protocol string) (Connection, bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return Connection{}, false
	}

	localAddr, err := parseHexAddr(fields[1])
	if err != nil {
		return Connection{}, false
	}

	remoteAddr, err := parseHexAddr(fields[2])
	if err != nil {
		return Connection{}, false
	}

	stateHex := fields[3]
	state := tcpStateFromHex(stateHex)

	uid, _ := strconv.Atoi(fields[7])
	inode, _ := strconv.ParseUint(fields[9], 10, 64)

	return Connection{
		Protocol:   protocol,
		LocalAddr:  localAddr,
		RemoteAddr: remoteAddr,
		State:      state,
		UID:        uid,
		Inode:      inode,
	}, true
}

// parseHexAddr converts hex address format to IP:port
func parseHexAddr(hexAddr string) (string, error) {
	parts := strings.Split(hexAddr, ":")
	if len(parts) != 2 {
		return "", fmt.Errorf("invalid address format: %s", hexAddr)
	}

	// Parse IP
	ip, err := parseHexIP(parts[0])
	if err != nil {
		return "", err
	}

	// Parse port
	portHex := parts[1]
	port, err := strconv.ParseInt(portHex, 16, 64)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("%s:%d", ip, port), nil
}

// parseHexIP converts hex IP to string
func parseHexIP(hexIP string) (string, error) {
	// Handle IPv4 (8 hex chars)
	if len(hexIP) == 8 {
		// Little-endian format
		ipInt, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			return "", err
		}

		return fmt.Sprintf("%d.%d.%d.%d",
			ipInt&0xFF,
			(ipInt>>8)&0xFF,
			(ipInt>>16)&0xFF,
			(ipInt>>24)&0xFF,
		), nil
	}

	// Handle IPv6 (32 hex chars)
	if len(hexIP) == 32 {
		// Parse as 4 groups of 8 hex chars (little-endian per group)
		var parts []string
		for i := 0; i < 32; i += 8 {
			group := hexIP[i : i+8]
			// Reverse byte order within group
			reversed := ""
			for j := len(group) - 2; j >= 0; j -= 2 {
				reversed += group[j : j+2]
			}
			parts = append(parts, reversed)
		}

		// Convert to standard IPv6 format
		ipv6 := ""
		for i := 0; i < len(parts); i++ {
			if i > 0 {
				ipv6 += ":"
			}
			// Take 4 hex chars at a time
			for j := 0; j < len(parts[i]); j += 4 {
				if j > 0 {
					ipv6 += ":"
				}
				ipv6 += parts[i][j : j+4]
			}
		}

		// Simplify using net package
		ip := net.ParseIP(ipv6)
		if ip == nil {
			return ipv6, nil // Return as-is if parse fails
		}
		return ip.String(), nil
	}

	return "", fmt.Errorf("invalid IP format: %s", hexIP)
}

// tcpStateFromHex converts hex TCP state to string
func tcpStateFromHex(hexState string) string {
	state, err := strconv.ParseInt(hexState, 16, 32)
	if err != nil {
		return "UNKNOWN"
	}

	states := []string{
		"", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1",
		"FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK",
		"LISTEN", "CLOSING",
	}

	if state >= 0 && int(state) < len(states) {
		return states[state]
	}

	return "UNKNOWN"
}

// reasonNotInAllowlist flags a destination outside the network allowlist.
const reasonNotInAllowlist = "IP not in network allowlist"

// checkSuspicious determines if a connection is suspicious. permitted (may be
// nil) reports destinations the firewall deliberately accepts; those are exempt
// from the private-network and allowlist checks, but not from the others.
// portPermitted (may be nil) reports an explicit permit for that exact port
// (see network.ExplicitPortPermits); only it exempts a suspicious port.
// gateway (may be nil) returns the container's bridge gateway, asked only for a
// DNS or DHCP port outside open mode.
func checkSuspicious(conn Connection, mode config.NetworkMode, allowedCIDRs []string, permitted, portPermitted PermittedDestinationFunc, gateway func() string) string {
	// Skip local connections (LISTEN state or localhost)
	if conn.State == "LISTEN" {
		return ""
	}

	// Loopback and unspecified addresses never leave the container.
	remoteIP := extractIP(conn.RemoteAddr)
	port := extractPort(conn.RemoteAddr)
	ip := net.ParseIP(remoteIP)
	if ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return ""
	}
	// The bridge's DNS and DHCP service: a resolver or DHCP client in the
	// container keeps a socket to it even where the firewall drops the packets.
	// By port only: any other port on the gateway is still checked. In open mode
	// nothing below flags these ports, so the gateway is not asked.
	if !mode.IsOpen() && (port == 53 || (port == 67 && strings.HasPrefix(conn.Protocol, "udp"))) && gateway != nil {
		if gw := net.ParseIP(gateway()); gw != nil && gw.Equal(ip) {
			return ""
		}
	}

	// A destination the firewall accepts on this port (a [[network.hosts]] LAN
	// service) is neither a private-network leak nor an allowlist violation. The
	// match is port-aware, so a probe of another port on that host still counts.
	// Only asked once a check would otherwise fire.
	firewallPermits := func() bool { return permitted != nil && permitted(conn.Protocol, remoteIP, port) }

	// The firewall blocks private destinations in every mode except open, which
	// allows LAN traffic.
	if !mode.IsOpen() && config.IsPrivateNetworkIP(remoteIP) && !firewallPermits() {
		return "Private address (should be blocked by firewall)"
	}

	// Check metadata endpoint
	if remoteIP == "169.254.169.254" {
		return "Cloud metadata endpoint access"
	}

	// Check allowlist (if network is restricted)
	if len(allowedCIDRs) > 0 && !inAllowlist(remoteIP, allowedCIDRs) && !firewallPermits() {
		return reasonNotInAllowlist
	}

	// Check suspicious ports
	if isSuspiciousPort(port) && (portPermitted == nil || !portPermitted(conn.Protocol, remoteIP, port)) {
		return fmt.Sprintf("Suspicious port: %d (common C2/backdoor port)", port)
	}

	return ""
}

// firewallRejects reports whether the firewall rejects conn's destination
// (permitted's verdict). No verdict (permitted nil) is not a rejection, nor is
// a TCP socket past SYN_SENT: its handshake got through the firewall.
func firewallRejects(conn Connection, permitted PermittedDestinationFunc) bool {
	if permitted == nil || (strings.HasPrefix(conn.Protocol, "tcp") && conn.State != "SYN_SENT") {
		return false
	}
	return !permitted(conn.Protocol, extractIP(conn.RemoteAddr), extractPort(conn.RemoteAddr))
}

// extractIP extracts IP address from "IP:port" string
func extractIP(addr string) string {
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		return addr[:idx]
	}
	return addr
}

// extractPort extracts port from "IP:port" string
func extractPort(addr string) int {
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		port, _ := strconv.Atoi(addr[idx+1:])
		return port
	}
	return 0
}

// inAllowlist checks if IP is in allowed CIDR ranges
func inAllowlist(ipStr string, allowedCIDRs []string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	for _, cidr := range allowedCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}

	return false
}

// isSuspiciousPort checks if port is commonly used for C2/backdoors
func isSuspiciousPort(port int) bool {
	// Common C2 and backdoor ports
	suspiciousPorts := []int{
		4444,  // Metasploit default
		5555,  // Common backdoor
		1234,  // Common reverse shell
		31337, // Elite/leet port
		12345, // NetBus
		6666,  // Various backdoors
		6667,  // IRC (sometimes C2)
		6697,  // IRC SSL
		8080,  // HTTP alt (when used for outbound)
	}

	for _, p := range suspiciousPorts {
		if port == p {
			return true
		}
	}

	return false
}
