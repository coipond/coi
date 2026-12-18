package monitor

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/coipond/coi/internal/container"
)

// containerScanTimeout bounds the per-poll container scan exec: the collector
// waits for every source, so a hung exec would stall detection.
var containerScanTimeout = 5 * time.Second

// containerScanWalkBudgetSec is the number of seconds the script's namespace
// walk may take. It is below containerScanTimeout so the script stops on its
// own and the poll keeps the tables it reached, instead of the exec being
// killed with the walk unfinished and nothing but the flushed fd section.
const containerScanWalkBudgetSec = "4"

// containerScanScript is a python3 script that prints two result sets, each
// after a "== <name>" line. After "== fds" it prints "<path> <protocol>" for
// each of fd 0 and fd 1 of every process that is a socket (the
// system.sockprotoname xattr). After "== <table>" lines it prints the tcp,
// tcp6, udp and udp6 tables of every network namespace that no thread is in
// but a socket keeps alive (a process opened the socket, then returned with
// setns). It finds the namespace of each socket fd in-process (pidfd_getfd,
// then the SIOCGSKNS ioctl), so its cost does not grow with a fork per
// socket. The fds pass runs first and is flushed: a python3 too old for the
// netns part (os.setns needs 3.12) still leaves it complete, and so does an
// exec stopped while the walk runs. With the argv word "fds" it stops there,
// so a caller that needs only the fd protocols does not pay for the walk.
const containerScanScript = `import os
import sys

pids = [p for p in os.listdir("/proc") if p.isdigit()]

sys.stdout.write("== fds\n")
for pid in pids:
    for fd in ("0", "1"):
        path = f"/proc/{pid}/fd/{fd}"
        try:
            proto = os.getxattr(path, "system.sockprotoname").decode()
        except OSError:
            continue
        sys.stdout.write(path + " " + proto.rstrip("\x00") + "\n")
sys.stdout.flush()

if sys.argv[1:] == ["fds"]:
    sys.exit(0)

import ctypes
import fcntl
import time

SIOCGSKNS = 0x894C
SYS_PIDFD_GETFD = 438
libc = ctypes.CDLL(None, use_errno=True)
deadline = time.monotonic() + ` + containerScanWalkBudgetSec + `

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
    if time.monotonic() > deadline:
        break
    try:
        fds = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        continue
    pidfd = -1
    sockets = 0
    for fd in fds:
        try:
            if not os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:"):
                continue
        except OSError:
            continue
        # The clock may have no vDSO fast path, so the deadline is read every
        # 256 socket fds, not per fd: 256 of them take a few ms, so the walk
        # still ends well below the exec's timeout.
        sockets += 1
        if sockets % 256 == 0 and time.monotonic() > deadline:
            break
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

// containerScanCommand is the container side of the per-poll scan: python3
// runs the script when the image has it, find prints the fd 0 and fd 1 link
// targets when it does not, so one exec answers every image. The script goes
// in on stdin, hence `python3 -`, and it gets the scan's argv words, so "fds"
// reaches it as a stop-after-fds flag. A python3 that dies partway (an image
// whose python3 is too old for the netns part) leaves the "== fds" section it
// printed and lets find add its own, where the parser keeps the first value
// per path.
const containerScanCommand = `command -v python3 >/dev/null 2>&1 && python3 - "$@" && exit 0; ` +
	`echo '== fds'; find /proc/[0-9]*/fd/0 /proc/[0-9]*/fd/1 -maxdepth 0 -lname 'socket:*' -printf '%p %l\n' 2>/dev/null; exit 0`

// containerScan is the one incus exec a poll runs inside the container,
// shared by every collector that needs container-side data: the first caller
// runs it, the others get the same output.
type containerScan struct {
	containerName string
	fdsOnly       bool
	once          sync.Once
	output        string
	err           error
}

// newContainerScan returns a scan that has not run yet.
func newContainerScan(containerName string) *containerScan {
	return &containerScan{containerName: containerName}
}

// newFdsOnlyScan returns a scan whose script stops after the "== fds"
// section: a caller that reads no network tables would walk the hidden
// namespaces for nothing.
func newFdsOnlyScan(containerName string) *containerScan {
	return &containerScan{containerName: containerName, fdsOnly: true}
}

// result runs the scan on first use and gives every caller its output.
func (s *containerScan) result(ctx context.Context) (string, error) {
	s.once.Do(func() {
		s.output, s.err = readContainerScan(ctx, s.containerName, s.fdsOnly)
	})
	return s.output, s.err
}

// readContainerScan resolves what the host may not read of the container's
// processes (no CAP_SYS_PTRACE over its uids): the stdio socket protocols and,
// unless fdsOnly stops the script after them, the tables of the hidden network
// namespaces, in one incus exec with the container's python3, or the fd link
// targets where the image has no python3 (images:debian/*). It runs the
// container's own python3, so root in the container can blind it; the host-side
// argv patterns do not depend on it.
var readContainerScan = readContainerScanViaIncus

// readContainerScanViaIncus runs the scan with one exec in the container.
func readContainerScanViaIncus(ctx context.Context, containerName string, fdsOnly bool) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, containerScanTimeout)
	defer cancel()
	args := []string{"exec", containerName, "--", "sh", "-c", containerScanCommand, "coi-scan"}
	if fdsOnly {
		args = append(args, "fds")
	}
	return container.IncusOutputInputContext(ctx, strings.NewReader(containerScanScript), args...)
}
