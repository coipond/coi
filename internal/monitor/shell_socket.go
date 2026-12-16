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

// readContainerFDs resolves container-side fd paths when the host may not read
// them (no CAP_SYS_PTRACE over the container's uids): one incus exec prints the
// socket protocol of each path with the container's python3, or the fd link
// targets where the image has no python3 (images:debian/*). It runs the
// container's own python3, so root in the container can blind it; the host-side
// argv patterns do not depend on it.
var readContainerFDs = readContainerFDsViaIncus

// markSocketShells sets StdioTCPSocket on every shell in processes whose fd 0
// or fd 1 is a TCP socket, in any network namespace: the protocol comes from
// the socket itself (the system.sockprotoname xattr of the fd), so no network
// table is read and a socket kept alive in a namespace no thread is in counts
// the same. Host /proc is read first; fds the host may not read are resolved
// with one incus exec. Where the image has no python3 that exec answers a
// socket inode instead of a protocol, and the tables of the shell's own
// namespace say whether it is TCP. Errors leave the processes unmarked: argv
// matching still runs.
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
	values, err := readContainerFDs(ctx, containerName, paths)
	if err != nil {
		return
	}
	markContainerFDShells(denied, values)
}

// markContainerFDShells marks the shells the container answered for. A value is
// a socket protocol, or the fd's link target where the image has no python3:
// "socket:[N]" is matched against the TCP tables of the shell's own namespace,
// where a socket of another namespace stays unmarked because reading its
// protocol is what needs python3. Any other value is the socket's own protocol.
func markContainerFDShells(denied map[string]*Process, values map[string]string) {
	byNetns := map[uint64]map[uint64]bool{} // netns key -> TCP socket inodes
	for path, value := range values {
		process, ok := denied[path]
		if !ok {
			continue
		}
		if inode := socketInode(value); inode != 0 {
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
			continue
		}
		if isTCPProtocol(value) {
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

// fdScanCommand is the container side of the socket check: python3 prints the
// protocol of each path when the image has it, find prints the fd link targets
// when it does not, so one exec answers every image. The script goes in on
// stdin, hence `python3 -`.
const fdScanCommand = `command -v python3 >/dev/null 2>&1 && python3 - "$@" && exit 0; ` +
	`find "$@" -maxdepth 0 -lname 'socket:*' -printf '%p %l\n' 2>/dev/null; exit 0`

// readContainerFDsViaIncus reads the paths with one exec in the container.
// Paths that vanished or are not sockets are left out.
func readContainerFDsViaIncus(ctx context.Context, containerName string, paths []string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, fdScanTimeout)
	defer cancel()
	args := append([]string{"exec", containerName, "--", "sh", "-c", fdScanCommand, "coi-fdscan"}, paths...)
	output, err := container.IncusOutputInputContext(ctx, strings.NewReader(fdProtocolScript), args...)
	if err != nil {
		return nil, err
	}
	return parseFDValues(output), nil
}

// parseFDValues parses "<path> <value>" lines, a value being a socket protocol
// or an fd link target.
func parseFDValues(output string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		path, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			values[path] = value
		}
	}
	return values
}
