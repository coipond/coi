package monitor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeSocketProc points the socket check at an empty fake /proc tree.
func fakeSocketProc(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	oldRoot := procRoot
	t.Cleanup(func() { procRoot = oldRoot })
	procRoot = root
	return root
}

// stubContainerScan answers the container scan without incus and returns the
// number of times it ran.
func stubContainerScan(t *testing.T, output string, err error) *int {
	t.Helper()
	old := readContainerScan
	t.Cleanup(func() { readContainerScan = old })
	calls := new(int)
	readContainerScan = func(context.Context, string, bool) (string, error) {
		*calls++
		return output, err
	}
	return calls
}

// realSocketLink opens a socket in the test process and returns a path the
// check resolves to it through /proc/self/fd, so its xattr answers like a
// live socket's.
func realSocketLink(t *testing.T, family, stype, protocol int) string {
	t.Helper()
	fd, err := unix.Socket(family, stype, protocol)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fmt.Sprintf("/proc/self/fd/%d", fd)
}

// fakeFDs gives host pid the fd 0 and fd 1 link targets in root.
func fakeFDs(t *testing.T, root string, pid int, fd0, fd1 string) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprint(pid), "fd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for fd, target := range []string{fd0, fd1} {
		if err := os.Symlink(target, filepath.Join(dir, fmt.Sprint(fd))); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMarkSocketShells(t *testing.T) {
	root := fakeSocketProc(t)
	tcp := realSocketLink(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	tcp6 := realSocketLink(t, unix.AF_INET6, unix.SOCK_STREAM, 0)
	unixSock := realSocketLink(t, unix.AF_UNIX, unix.SOCK_STREAM, 0)
	udp := realSocketLink(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	fakeFDs(t, root, 10, tcp, tcp)                   // sh on the TCP socket
	fakeFDs(t, root, 11, "/dev/pts/0", "/dev/pts/0") // interactive shell
	fakeFDs(t, root, 12, "pipe:[77]", tcp)           // stdout only
	fakeFDs(t, root, 13, tcp, tcp)                   // not a shell
	fakeFDs(t, root, 14, unixSock, unixSock)         // unix socket, not TCP
	fakeFDs(t, root, 15, tcp, "pipe:[1]")            // busybox sh, stdin only
	fakeFDs(t, root, 16, tcp6, tcp6)                 // tcp6 socket
	fakeFDs(t, root, 17, udp, udp)                   // udp socket, not TCP

	procs := []Process{
		{PID: 10, Name: "sh", Command: "sh"},
		{PID: 11, Name: "bash", Command: "bash"},
		{PID: 12, Name: "dash", Command: "dash"},
		{PID: 13, Name: "sleep", Command: "sleep 30"},
		{PID: 14, Name: "zsh", Command: "zsh"},
		{PID: 15, Name: "busybox", Command: "busybox sh"},
		{PID: 16, Name: "bash", Command: "bash"},
		{PID: 17, Name: "sh", Command: "sh"},
	}
	calls := stubContainerScan(t, "", nil)
	markSocketShells(t.Context(), newContainerScan("c"), procs)

	if *calls != 0 {
		t.Errorf("container scans = %d, want none when the host reads every fd", *calls)
	}
	want := map[int]bool{10: true, 12: true, 15: true, 16: true}
	for _, p := range procs {
		if p.StdioTCPSocket != want[p.PID] {
			t.Errorf("PID %d (%s): StdioTCPSocket = %v, want %v", p.PID, p.Command, p.StdioTCPSocket, want[p.PID])
		}
	}
}

// fakeDeniedFDs gives host pid fd 0 and fd 1 the host may not read (a mode-000
// fd directory) and the container PID nsPID in its status.
func fakeDeniedFDs(t *testing.T, root string, pid, nsPID int) {
	t.Helper()
	fakeFDs(t, root, pid, "pipe:[1]", "pipe:[1]")
	status := fmt.Sprintf("Name:\tsh\nNSpid:\t%d\t%d\n", pid, nsPID)
	if err := os.WriteFile(filepath.Join(root, fmt.Sprint(pid), "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	fdDir := filepath.Join(root, fmt.Sprint(pid), "fd")
	if err := os.Chmod(fdDir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })
}

func TestMarkSocketShellsFallsBackToContainerWhenHostDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	root := fakeSocketProc(t)
	// The container reports a TCP socket on fd 0 of pid 7 and a unix socket on
	// fd 1 of pid 8; the host may read neither fd directory.
	fakeDeniedFDs(t, root, 20, 7)
	fakeDeniedFDs(t, root, 21, 8)

	calls := stubContainerScan(t, "== fds\n/proc/7/fd/0 TCP\n/proc/8/fd/1 UNIX-STREAM\n", nil)

	procs := []Process{{PID: 20, Name: "sh", Command: "sh"}, {PID: 21, Name: "sh", Command: "sh"}}
	markSocketShells(t.Context(), newContainerScan("c"), procs)

	if *calls != 1 {
		t.Errorf("container scans = %d, want one per poll", *calls)
	}
	if !procs[0].StdioTCPSocket {
		t.Error("shell on a TCP socket not marked through the container fallback")
	}
	if procs[1].StdioTCPSocket {
		t.Error("shell on a unix socket marked through the container fallback")
	}
}

// TestMarkSocketShellsWithoutPython3MarksSocketOfOwnNetns covers an image
// without python3 (images:debian/*), where the container answers the fd paths
// with their link targets: an inode the shell's own namespace lists is TCP. The
// answer costs one exec, not a failed one and then a working one.
func TestMarkSocketShellsWithoutPython3MarksSocketOfOwnNetns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	root := fakeSocketProc(t)
	fakeDeniedFDs(t, root, 30, 9)
	fakeNetTables(t, root, 30, nestedC2Line)
	calls := stubContainerScan(t, "== fds\n/proc/9/fd/0 socket:[777]\n", nil)

	procs := []Process{{PID: 30, Name: "sh", Command: "sh"}}
	markSocketShells(t.Context(), newContainerScan("c"), procs)
	if !procs[0].StdioTCPSocket {
		t.Errorf("shell on inode 777 of its own namespace not marked after %d execs", *calls)
	}
	if *calls != 1 {
		t.Errorf("container execs = %d, want one per poll", *calls)
	}
}

// TestMarkSocketShellsWithoutPython3MissesOtherNetnsSocket states what the
// inode answer cannot do: without python3 the protocol of a socket of another
// namespace stays unknown, and the shell stays unmarked.
func TestMarkSocketShellsWithoutPython3MissesOtherNetnsSocket(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	root := fakeSocketProc(t)
	fakeDeniedFDs(t, root, 30, 9)
	fakeNetTables(t, root, 30)
	stubContainerScan(t, "== fds\n/proc/9/fd/0 socket:[777]\n", nil)

	procs := []Process{{PID: 30, Name: "sh", Command: "sh"}}
	markSocketShells(t.Context(), newContainerScan("c"), procs)
	if procs[0].StdioTCPSocket {
		t.Error("a socket of another namespace is not known to be TCP without python3")
	}
}

// TestMarkSocketShellsKeepsNonSocketStdioOffTheContainer: a pipe or a pty on
// stdio answers no protocol (EOPNOTSUPP), and must not send the check to the
// container: that would be one exec per poll for every ordinary shell.
func TestMarkSocketShellsKeepsNonSocketStdioOffTheContainer(t *testing.T) {
	root := fakeSocketProc(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	fakeFDs(t, root, 40, fmt.Sprintf("/proc/self/fd/%d", r.Fd()), "/dev/null")
	status := "Name:\tsh\nNSpid:\t40\t11\n"
	if err := os.WriteFile(filepath.Join(root, "40", "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}

	procs := []Process{{PID: 40, Name: "sh", Command: "sh"}}
	calls := stubContainerScan(t, "", nil)
	markSocketShells(t.Context(), newContainerScan("c"), procs)
	if procs[0].StdioTCPSocket {
		t.Error("a pipe and a character device are not a TCP socket")
	}
	if *calls != 0 {
		t.Errorf("container scans = %d, want none for a shell without a socket fd", *calls)
	}
}

func TestMarkSocketShellsIgnoresShellsWithoutSocket(t *testing.T) {
	root := fakeSocketProc(t)
	fakeFDs(t, root, 11, "/dev/pts/0", "pipe:[1]")
	procs := []Process{
		{PID: 13, Name: "sleep", Command: "sleep 1"},
		{PID: 11, Name: "bash", Command: "bash"},
	}
	calls := stubContainerScan(t, "", nil)
	markSocketShells(t.Context(), newContainerScan("c"), procs)
	for _, p := range procs {
		if p.StdioTCPSocket {
			t.Errorf("PID %d marked without a socket", p.PID)
		}
	}
	if *calls != 0 {
		t.Errorf("container scans = %d, want none for shells without a socket fd", *calls)
	}
}

// hiddenNetnsShellHolder makes a TCP socket pair, moves the process into a new
// network namespace, and execs a shell holding the socket on fd 0 and fd 1: the
// socket stays in the namespace the shell left, so nothing under the shell's
// /proc/<pid>/net lists it. It prints the socket's inode after the move, so a
// test that reads the tables afterwards already sees the new namespace.
const hiddenNetnsShellHolder = `
import os
from socket import AF_INET, SOCK_STREAM, socket

srv = socket(AF_INET, SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
cli = socket(AF_INET, SOCK_STREAM)
cli.connect(srv.getsockname())
conn, _ = srv.accept()
os.unshare(os.CLONE_NEWNET)
print(os.fstat(conn.fileno()).st_ino, flush=True)
os.dup2(conn.fileno(), 0)
os.dup2(conn.fileno(), 1)
os.execv("/bin/sh", ["/bin/sh", "-c", "sleep 60"])
`

// netnsListsSocket reports whether host pid's own network namespace tables list
// the socket inode.
func netnsListsSocket(t *testing.T, pid int, inode uint64) bool {
	t.Helper()
	for _, table := range []string{"tcp", "tcp6"} {
		conns, err := parseProcNetTCP(fmt.Sprintf("/proc/%d/net/%s", pid, table), table)
		if err != nil {
			t.Fatalf("read %d's %s: %v", pid, table, err)
		}
		for _, c := range conns {
			if c.Inode == inode {
				return true
			}
		}
	}
	return false
}

// TestMarkSocketShellsMarksSocketOfAnotherNetns marks a shell whose stdio
// socket lives in a namespace the shell itself is not in. Needs root for
// network namespaces, so it skips in ordinary CI runs.
func TestMarkSocketShellsMarksSocketOfAnotherNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	cmd := exec.Command("python3", "-c", hiddenNetnsShellHolder)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	var inode uint64
	if _, err := fmt.Fscan(stdout, &inode); err != nil {
		t.Fatalf("holder: %v", err)
	}
	pid := cmd.Process.Pid

	// The premise: the shell's own namespace does not know the socket, so no
	// amount of table reading finds it.
	if netnsListsSocket(t, pid, inode) {
		t.Fatalf("socket %d is in the shell's own namespace, want another", inode)
	}

	procs := []Process{{PID: pid, Name: "sh", Command: "sh"}}
	calls := stubContainerScan(t, "", nil)
	markSocketShells(t.Context(), newContainerScan("c"), procs)
	if !procs[0].StdioTCPSocket {
		t.Errorf("shell on socket %d of another namespace not marked", inode)
	}
	if *calls != 0 {
		t.Errorf("container scans = %d, want none when the host reads the shell's fds", *calls)
	}
}

func TestSocketProtocol(t *testing.T) {
	if got, err := socketProtocol(realSocketLink(t, unix.AF_INET, unix.SOCK_STREAM, 0)); err != nil || got != "TCP" {
		t.Errorf(`socketProtocol(TCP socket) = %q, %v, want "TCP"`, got, err)
	}
	if got, err := socketProtocol(realSocketLink(t, unix.AF_UNIX, unix.SOCK_STREAM, 0)); err != nil || got != "UNIX-STREAM" {
		t.Errorf(`socketProtocol(unix socket) = %q, %v, want "UNIX-STREAM"`, got, err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	if _, err := socketProtocol(fmt.Sprintf("/proc/self/fd/%d", r.Fd())); !errors.Is(err, unix.EOPNOTSUPP) {
		t.Errorf("socketProtocol(pipe) err = %v, want EOPNOTSUPP", err)
	}
	if _, err := socketProtocol("/proc/self/fd/99999"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("socketProtocol(missing) err = %v, want ENOENT", err)
	}
}

func TestIsTCPProtocol(t *testing.T) {
	tcp := []string{"TCP", "TCPv6", "MPTCP", "MPTCPv6"}
	other := []string{"UNIX-STREAM", "UNIX-DGRAM", "UDP", "UDPv6", "NETLINK", ""}
	for _, proto := range tcp {
		if !isTCPProtocol(proto) {
			t.Errorf("isTCPProtocol(%q) = false, want true", proto)
		}
	}
	for _, proto := range other {
		if isTCPProtocol(proto) {
			t.Errorf("isTCPProtocol(%q) = true, want false", proto)
		}
	}
}

func TestParseFDValues(t *testing.T) {
	output := "== fds\n/proc/7/fd/0 TCP\n/proc/7/fd/1 socket:[777]\n/proc/7/fd/2 \n/proc/7/fd/3\n" +
		"== fds\n/proc/7/fd/0 socket:[5]\n" +
		"== tcp\n/proc/8/fd/0 TCP\n"
	values := parseFDValues(output)
	if values["/proc/7/fd/0"] != "TCP" || values["/proc/7/fd/1"] != "socket:[777]" {
		t.Errorf("values = %v, want the protocol and the link target", values)
	}
	if len(values) != 2 {
		t.Errorf("values = %v, want the two lines that carry a value", values)
	}
}

func TestDetectReverseShellsFlagsSocketShell(t *testing.T) {
	threats := DetectReverseShells([]Process{
		{PID: 1, Command: "sh", Name: "sh", StdioTCPSocket: true},
		{PID: 2, Command: "sh", Name: "sh"},
	})
	if len(threats) != 1 || threats[0].PID != 1 {
		t.Fatalf("threats = %+v, want one for PID 1", threats)
	}
	if threats[0].Pattern != stdioTCPSocketPattern || threats[0].Class != ReverseShellClassStrong {
		t.Errorf("threat = %+v, want strong %q", threats[0], stdioTCPSocketPattern)
	}
}

func TestSocketShellIsCriticalWhateverTheOneLinerPolicy(t *testing.T) {
	// The command line also matches the python one-liner pattern.
	shell := Process{PID: 1, Name: "bash", Command: "bash -c python3 -c 'print(1)' # tcp", StdioTCPSocket: true}
	for _, policy := range []string{"critical", "warn", "off"} {
		d := NewDetector(0, 0).WithReverseShellOneLinerPolicy(policy)
		events := d.Analyze(MonitorSnapshot{Processes: ProcessStats{Available: true, Processes: []Process{shell}}})
		if len(events) != 1 || events[0].Level != ThreatLevelCritical {
			t.Errorf("policy %q: events = %+v, want one critical", policy, events)
		}
	}

	// A strong argv match keeps its own pattern.
	threats := DetectReverseShells([]Process{{PID: 2, Name: "bash", Command: "bash -i", StdioTCPSocket: true}})
	if len(threats) != 1 || threats[0].Pattern != "bash -i" {
		t.Errorf("threats = %+v, want one with pattern bash -i", threats)
	}
}
