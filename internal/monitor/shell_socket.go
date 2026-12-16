package monitor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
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

// markSocketShells sets StdioTCPSocket on every shell in processes whose fd 0
// or fd 1 is a TCP socket, in any network namespace: the protocol comes from
// the socket itself (the system.sockprotoname xattr of the fd), so no network
// table is read and a socket kept alive in a namespace no thread is in counts
// the same. Host /proc is read first; fds the host may not read are resolved
// with one incus exec. Errors leave the processes unmarked: argv matching
// still runs.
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

	if len(denied) > 0 {
		paths := make([]string, 0, len(denied))
		for p := range denied {
			paths = append(paths, p)
		}
		if protos, err := readContainerFDProtocols(ctx, containerName, paths); err == nil {
			for p, proto := range protos {
				if process, ok := denied[p]; ok && isTCPProtocol(proto) {
					process.StdioTCPSocket = true
				}
			}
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
