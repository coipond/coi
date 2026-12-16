package monitor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/coipond/coi/internal/container"
)

// procRoot is the /proc the monitor reads host-side (sockets, network tables,
// cgroups of host PIDs); tests point it at a fake tree.
var procRoot = "/proc"

// fdScanTimeout bounds the incus execs that read fds from inside the
// container (the socket check's fallback, hidden network namespaces): the
// collector waits for every source, so a hung exec would stall detection.
var fdScanTimeout = 5 * time.Second

// readContainerFDProtocols resolves the socket protocol of container-side fd
// paths when the host may not read them (no CAP_SYS_PTRACE over the
// container's uids). It runs the container's own python3, so root in the
// container can blind it; the host-side argv patterns do not depend on it.
var readContainerFDProtocols = readContainerFDProtocolsViaIncus

// readContainerFDLinks resolves the link targets of the same paths with the
// container's own sh and find, for images without python3 (images:debian/*).
var readContainerFDLinks = readContainerFDLinksViaIncus

// markSocketShells sets StdioTCPSocket on every shell in processes whose fd 0
// or fd 1 is a TCP socket, in any network namespace: the protocol comes from
// the socket itself (the system.sockprotoname xattr of the fd), so no network
// table is read and a socket kept alive in a namespace no thread is in counts
// the same. Host /proc is read first; fds the host may not read are resolved
// with one incus exec, and images without python3 fall back to the socket
// inode in the tables of the shell's own namespace. Errors leave the
// processes unmarked: argv matching still runs.
func markSocketShells(ctx context.Context, containerName string, processes []Process) {
	denied := map[string]*Process{} // container-side fd path -> process
	for i := range processes {
		process := &processes[i]
		if !isShellProcess(*process, strings.ToLower(process.Command)) {
			continue
		}
		for _, fd := range []int{0, 1} {
			proto, err := socketProtocol(fmt.Sprintf("%s/%d/fd/%d", procRoot, process.PID, fd))
			if err == nil {
				if isTCPProtocol(proto) {
					process.StdioTCPSocket = true
				}
				continue
			}
			if !errors.Is(err, fs.ErrPermission) {
				continue
			}
			if nsPID := containerPID(process.PID); nsPID > 0 {
				denied[fmt.Sprintf("/proc/%d/fd/%d", nsPID, fd)] = process
			}
		}
	}

	if len(denied) == 0 {
		return
	}
	paths := make([]string, 0, len(denied))
	for p := range denied {
		paths = append(paths, p)
	}
	// One deadline covers both execs: a container that hangs the protocol
	// reader must not get the link reader to hang after it.
	ctx, cancel := context.WithTimeout(ctx, fdScanTimeout)
	defer cancel()

	if protos, err := readContainerFDProtocols(ctx, containerName, paths); err == nil {
		for p, proto := range protos {
			if process, ok := denied[p]; ok && isTCPProtocol(proto) {
				process.StdioTCPSocket = true
			}
		}
		return
	}
	markLinkedSocketShells(ctx, containerName, denied, paths)
}

// markLinkedSocketShells covers images without python3 (images:debian/*), where
// the container cannot answer a protocol: one find run reads the socket inode
// of each fd, and an inode the tables of the shell's own namespace list is a
// TCP socket. There a socket of another namespace stays unmarked - reading its
// protocol is what needs python3.
func markLinkedSocketShells(ctx context.Context, containerName string, denied map[string]*Process, paths []string) {
	links, err := readContainerFDLinks(ctx, containerName, paths)
	if err != nil {
		return
	}
	byNetns := map[uint64]map[uint64]bool{} // netns key -> TCP socket inodes
	for path, link := range links {
		process, ok := denied[path]
		inode := socketInode(link)
		if !ok || inode == 0 {
			continue
		}
		key, known := netnsKey(process.PID)
		inodes := byNetns[key]
		if inodes == nil {
			inodes = tcpSocketInodes(process.PID)
			if known {
				byNetns[key] = inodes
			}
		}
		if inodes[inode] {
			process.StdioTCPSocket = true
		}
	}
}

// socketProtocol returns the protocol name of the socket at an fd path (the
// system.sockprotoname xattr, e.g. "TCP", "UNIX-STREAM"), answered by the
// socket itself whatever network namespace it lives in. A path that is not a
// socket gives EOPNOTSUPP.
func socketProtocol(path string) (string, error) {
	buf := make([]byte, 64)
	n, err := unix.Getxattr(path, "system.sockprotoname", buf)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(string(buf[:n]), "\x00"), nil
}

// isTCPProtocol reports the names the kernel answers for inet stream sockets:
// TCP and TCPv6, and MPTCP and MPTCPv6, which is what a Go TCP listener is on a
// kernel that allows MPTCP.
func isTCPProtocol(proto string) bool {
	switch proto {
	case "TCP", "TCPv6", "MPTCP", "MPTCPv6":
		return true
	}
	return false
}

// tcpSocketInodes returns the socket inodes in the TCP tables of the network
// namespace of host pid (/proc/<pid>/net is readable without ptrace rights).
func tcpSocketInodes(pid int) map[uint64]bool {
	inodes := map[uint64]bool{}
	for _, table := range []string{"tcp", "tcp6"} {
		conns, _ := parseProcNetTCP(fmt.Sprintf("%s/%d/net/%s", procRoot, pid, table), table)
		for _, c := range conns {
			if c.Inode != 0 {
				inodes[c.Inode] = true
			}
		}
	}
	return inodes
}

// socketInode returns N from an fd link "socket:[N]", or 0.
func socketInode(link string) uint64 {
	rest, ok := strings.CutPrefix(link, "socket:[")
	if !ok {
		return 0
	}
	inode, err := strconv.ParseUint(strings.TrimSuffix(rest, "]"), 10, 64)
	if err != nil {
		return 0
	}
	return inode
}

// containerPID returns the PID of host pid in the container's PID namespace,
// or 0.
func containerPID(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/status", procRoot, pid))
	if err != nil {
		return 0
	}
	_, _, _, nsPID := parseStatusFields(string(data))
	return nsPID
}

// fdProtocolScript prints "<path> <protocol>" for each argv path whose fd is a
// socket (the system.sockprotoname xattr). Like hiddenNetnsScript it goes on
// the container's python3 stdin.
const fdProtocolScript = `import os
import sys

for path in sys.argv[1:]:
    try:
        proto = os.getxattr(path, "system.sockprotoname").decode()
    except OSError:
        continue
    sys.stdout.write(path + " " + proto.rstrip("\x00") + "\n")
`

// readContainerFDProtocolsViaIncus reads the socket protocols of paths with
// one python3 run in the container. Paths that vanished or are not sockets
// are left out.
func readContainerFDProtocolsViaIncus(ctx context.Context, containerName string, paths []string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, fdScanTimeout)
	defer cancel()
	args := append([]string{"exec", containerName, "--", "python3", "-"}, paths...)
	output, err := container.IncusOutputInputContext(ctx, strings.NewReader(fdProtocolScript), args...)
	if err != nil {
		return nil, err
	}
	return parseFDProtocols(output), nil
}

// parseFDProtocols parses "<path> <protocol>" lines. A path that printed no
// protocol is left out.
func parseFDProtocols(output string) map[string]string {
	protos := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		path, proto, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			protos[path] = proto
		}
	}
	return protos
}

// readContainerFDLinksViaIncus reads the link targets of paths with one find
// run in the container. Paths that vanished or are no socket are left out.
func readContainerFDLinksViaIncus(ctx context.Context, containerName string, paths []string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, fdScanTimeout)
	defer cancel()
	args := []string{
		"exec", containerName, "--",
		"sh", "-c", `find "$@" -maxdepth 0 -lname 'socket:*' -printf '%p %l\n' 2>/dev/null; exit 0`, "coi-fdscan",
	}
	output, err := container.IncusOutputContext(ctx, append(args, paths...)...)
	if err != nil {
		return nil, err
	}
	return parseFDLinks(output), nil
}

// parseFDLinks parses "<path> <link>" lines.
func parseFDLinks(output string) map[string]string {
	links := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		path, link, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			links[path] = link
		}
	}
	return links
}
