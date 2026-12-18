package monitor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// containerScanArm is the fake incus arm that runs the scan's container
// command for real: incus's own flags come before the exec, so the arm shifts
// to -c to find it, then runs it with the script still on stdin. at is what
// runs the command, plain `sh` or `env PATH=<dir> sh` to take python3 off
// PATH.
func containerScanArm(at string) string {
	return `*"exec c1 -- sh -c"*) while [ "$1" != -c ]; do shift; done; shift; cmd=$1; shift; exec ` +
		at + ` -c "$cmd" "$@" ;;`
}

func TestContainerScanSendsScriptOnStdin(t *testing.T) {
	stdin := filepath.Join(t.TempDir(), "stdin")
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) cat > `+stdin+`; printf '== fds\n/proc/7/fd/0 TCP\n== udp\n`+hiddenC2Line+`' ;;`)

	output, err := newContainerScan("c1").result(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(stdin); string(got) != containerScanScript {
		t.Errorf("python3 got stdin %q, want containerScanScript", got)
	}
	if values := parseFDValues(output); values["/proc/7/fd/0"] != "TCP" {
		t.Errorf("values = %v, want the TCP the script printed", values)
	}
	if conns := parseNetTableSections(output); len(conns) != 1 || conns[0].Inode != 888 {
		t.Errorf("got %+v, want the socket the script printed", conns)
	}
}

// tcpStdioChild starts a sleep whose fd 0 is a TCP socket, so the scan finds
// /proc/<pid>/fd/0 as a socket, and returns its PID and the socket's inode.
func tcpStdioChild(t *testing.T) (int, uint64) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		t.Fatal(err)
	}
	sock := os.NewFile(uintptr(fd), "tcp-socket")
	child := exec.Command("sleep", "30")
	child.Stdin = sock
	if err := child.Start(); err != nil {
		sock.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sock.Close()
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
	})
	return child.Process.Pid, st.Ino
}

// TestContainerScanRunsTheScript hands containerScanScript to python3 for
// real (the fake incus keeps it on stdin), so a script that asks for the
// wrong xattr or prints the wrong format fails here.
func TestContainerScanRunsTheScript(t *testing.T) {
	pid, _ := tcpStdioChild(t)
	fakePauseIncus(t, containerScanArm("sh"))

	output, err := newContainerScan("c1").result(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	values := parseFDValues(output)
	path := fmt.Sprintf("/proc/%d/fd/0", pid)
	if values[path] != "TCP" {
		t.Errorf("values[%s] = %q, want TCP", path, values[path])
	}
}

// TestContainerScanWithoutPython3RunsFind runs the container side with python3
// off PATH, as an image without it (images:debian/*) is: the same exec answers
// each socket fd with its link target.
func TestContainerScanWithoutPython3RunsFind(t *testing.T) {
	bin := t.TempDir()
	for _, tool := range []string{"sh", "find"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s: %v", tool, err)
		}
		if err := os.Symlink(path, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	pid, ino := tcpStdioChild(t)
	fakePauseIncus(t, containerScanArm("env PATH="+bin+" sh"))

	output, err := newContainerScan("c1").result(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	values := parseFDValues(output)
	path := fmt.Sprintf("/proc/%d/fd/0", pid)
	if want := fmt.Sprintf("socket:[%d]", ino); values[path] != want {
		t.Errorf("values[%s] = %q, want %s", path, values[path], want)
	}
}

// TestContainerScanOldPythonKeepsFdsSection runs the real script under a
// python3 without os.setns and os.pidfd_open — what an image whose python3 is
// too old for the netns part (os.setns needs 3.12, os.pidfd_open needs 3.9)
// looks like: the script crashes there, after the "== fds" section it already
// printed, and its protocol wins over the find fallback the shell adds.
func TestContainerScanOldPythonKeepsFdsSection(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3: %v", err)
	}
	bin := t.TempDir()
	for _, tool := range []string{"sh", "find"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s: %v", tool, err)
		}
		if err := os.Symlink(path, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	wrapper := filepath.Join(bin, "scan_wrapper.py")
	py := "import os, sys\n" +
		"for name in (\"setns\", \"pidfd_open\"):\n" +
		"    try:\n" +
		"        delattr(os, name)\n" +
		"    except AttributeError:\n" +
		"        pass\n" +
		"exec(compile(sys.stdin.read(), \"<scan>\", \"exec\"))\n"
	if err := os.WriteFile(wrapper, []byte(py), 0o644); err != nil {
		t.Fatal(err)
	}
	python3 := "#!/bin/sh\nexec " + python + " " + wrapper + "\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(python3), 0o755); err != nil {
		t.Fatal(err)
	}
	pid, _ := tcpStdioChild(t)
	fakePauseIncus(t, containerScanArm("env PATH="+bin+" sh"))

	output, err := newContainerScan("c1").result(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	values := parseFDValues(output)
	path := fmt.Sprintf("/proc/%d/fd/0", pid)
	if values[path] != "TCP" {
		t.Errorf("values[%s] = %q, want the TCP python printed before it died", path, values[path])
	}
}

// TestContainerScanFdsOnlyStopsAfterTheFdsSection runs the real script with the
// fds flag under a python3 that fails once the netns part starts: a caller that
// needs only the fd protocols must not walk the namespaces. The same fake
// without the flag shows the sentinel does catch that part, so the first result
// is the script stopping and not a test that measures nothing.
func TestContainerScanFdsOnlyStopsAfterTheFdsSection(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3: %v", err)
	}
	bin := t.TempDir()
	for _, tool := range []string{"sh", "find"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s: %v", tool, err)
		}
		if err := os.Symlink(path, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	wrapper := filepath.Join(bin, "scan_wrapper.py")
	py := "import os, sys\n" +
		"listdir = os.listdir\n" +
		"def checked(path):\n" +
		"    if str(path).endswith(\"/task\"):\n" +
		"        raise RuntimeError(\"the netns part ran\")\n" +
		"    return listdir(path)\n" +
		"os.listdir = checked\n" +
		"exec(compile(sys.stdin.read(), \"<scan>\", \"exec\"))\n"
	if err := os.WriteFile(wrapper, []byte(py), 0o644); err != nil {
		t.Fatal(err)
	}
	// The scan calls `python3 - [fds]`: the shim drops the "-", keeps the flag.
	python3 := "#!/bin/sh\nshift\nexec " + python + " " + wrapper + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(python3), 0o755); err != nil {
		t.Fatal(err)
	}
	pid, ino := tcpStdioChild(t)
	fakePauseIncus(t, containerScanArm("env PATH="+bin+" sh"))
	path := fmt.Sprintf("/proc/%d/fd/0", pid)

	output, err := newFdsOnlyScan("c1").result(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := parseFDValues(output)[path]; got != "TCP" {
		t.Errorf("fds-only values[%s] = %q, want TCP", path, got)
	}
	if n := strings.Count(output, "== fds"); n != 1 {
		t.Errorf("fds-only output has %d fd sections, want one: the find fallback means python3 died\n%s", n, output)
	}
	output, err = newContainerScan("c1").result(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(output, "== fds"); n != 2 {
		t.Errorf("full output has %d fd sections, want python3's and find's: the sentinel must die in the netns part\n%s", n, output)
	}
	if want := fmt.Sprintf("socket:[%d]", ino); !strings.Contains(output, want) {
		t.Errorf("full output lacks %s, want find's answer for the socket fd", want)
	}
}

func TestContainerScanBoundsHungExec(t *testing.T) {
	old := containerScanTimeout
	t.Cleanup(func() { containerScanTimeout = old })
	containerScanTimeout = 200 * time.Millisecond
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) exec sleep 30 ;;`)

	start := time.Now()
	output, err := newContainerScan("c1").result(t.Context())
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("took %v, want the exec stopped near containerScanTimeout", elapsed)
	}
	if output != "" || err == nil {
		t.Errorf("got %q, %v, want none from a timed-out exec", output, err)
	}
}

func TestContainerScanRunsOncePerPoll(t *testing.T) {
	logPath := fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf '== fds\n/proc/7/fd/0 TCP\n' ;;`)

	scan := newContainerScan("c1")
	outputs := make([]string, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range outputs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outputs[i], errs[i] = scan.result(t.Context())
		}()
	}
	wg.Wait()
	for i := range outputs {
		if errs[i] != nil || !strings.Contains(outputs[i], "/proc/7/fd/0 TCP") {
			t.Errorf("caller %d got %q, %v, want the scan output", i, outputs[i], errs[i])
		}
	}
	calls, _ := os.ReadFile(logPath)
	if n := strings.Count(string(calls), "exec c1"); n != 1 {
		t.Errorf("got %d incus execs, want one per poll: %q", n, calls)
	}
}

// TestContainerScanSharedByBothChecks runs the network and the socket check
// with one scan: the poll execs once and both get their result.
func TestContainerScanSharedByBothChecks(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	fakeHiddenNetnsCgroup(t)
	fakeDeniedFDs(t, procRoot, 40, 7)
	logPath := fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf '== fds\n/proc/7/fd/0 TCP\n== udp\n`+hiddenC2Line+`' ;;`)

	scan := newContainerScan("c1")
	conns, pid, err := parseConnections(t.Context(), "c1", "", scan)
	if err != nil || pid != 40 {
		t.Fatalf("got pid %d, err %v, want 40 and no error", pid, err)
	}
	if len(conns) != 1 || conns[0].Inode != 888 {
		t.Errorf("got %+v, want the hidden namespace's socket", conns)
	}
	procs := []Process{{PID: 40, Name: "sh", Command: "sh"}}
	markSocketShells(t.Context(), scan, procs)
	if !procs[0].StdioTCPSocket {
		t.Error("shell on the TCP socket the scan answered not marked")
	}
	calls, _ := os.ReadFile(logPath)
	if n := strings.Count(string(calls), "exec c1"); n != 1 {
		t.Errorf("got %d incus execs, want one for both checks: %q", n, calls)
	}
}

// TestCollectRunsOneFullScanPerPoll: the poll's two collectors share one exec,
// and it is the full scan — the network collector needs the hidden-netns tables
// a process read on its own would skip.
func TestCollectRunsOneFullScanPerPoll(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	fakeHiddenNetnsCgroup(t)
	fakeDeniedFDs(t, procRoot, 40, 7)
	logPath := fakePauseIncus(t,
		`*"coi-scan fds"*) printf '== fds\n/proc/7/fd/0 TCP\n' ;;`,
		`*"exec c1 -- sh -c"*) printf '== fds\n/proc/7/fd/0 TCP\n== udp\n`+hiddenC2Line+`' ;;`)
	oldWalk := collectProcessesViaHostProc
	t.Cleanup(func() { collectProcessesViaHostProc = oldWalk })
	collectProcessesViaHostProc = func(context.Context, string) ([]Process, error) {
		return []Process{{PID: 40, Name: "sh", Command: "sh"}}, nil
	}

	snapshot, err := NewCollector("c1", "", t.TempDir(), nil).Collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(logPath)
	if n := strings.Count(string(calls), "exec c1 -- sh -c"); n != 1 {
		t.Errorf("got %d container execs, want the poll's one shared scan: %q", n, calls)
	}
	hidden := false
	for _, conn := range snapshot.Network.Connections {
		if conn.Inode == 888 {
			hidden = true
		}
	}
	if !hidden {
		t.Errorf("connections = %+v, want the hidden namespace's socket: the poll must run the full scan",
			snapshot.Network.Connections)
	}
	shells := snapshot.Processes.Processes
	if !snapshot.Processes.Available || len(shells) != 1 || !shells[0].StdioTCPSocket {
		t.Errorf("processes = %+v, want the shell marked from that same scan", snapshot.Processes)
	}
}

// TestContainerScanTimeoutKeepsTheFdsAnswer is the state-table row "netns part
// times out, fds ok": the exec is stopped while the walk runs, and the fd
// section the script flushed before it still marks the shell.
func TestContainerScanTimeoutKeepsTheFdsAnswer(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	old := containerScanTimeout
	t.Cleanup(func() { containerScanTimeout = old })
	containerScanTimeout = 200 * time.Millisecond
	fakeHiddenNetnsCgroup(t)
	fakeDeniedFDs(t, procRoot, 40, 7)
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf '== fds\n/proc/7/fd/0 TCP\n'; exec sleep 30 ;;`)

	procs := []Process{{PID: 40, Name: "sh", Command: "sh"}}
	markSocketShells(t.Context(), newContainerScan("c1"), procs)
	if !procs[0].StdioTCPSocket {
		t.Error("shell unmarked: the fd section printed before the hang must still count")
	}
}

// TestContainerScanFlushesTheFdsSection runs the real script under a python3
// that hangs once the netns part starts, so the exec is stopped: the fd section
// must still reach the caller, which is what flushing it buys. The hang lasts a
// beat past the timeout on purpose: the killed shell leaves python holding the
// pipe until it finishes.
func TestContainerScanFlushesTheFdsSection(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3: %v", err)
	}
	old := containerScanTimeout
	t.Cleanup(func() { containerScanTimeout = old })
	containerScanTimeout = 500 * time.Millisecond
	bin := t.TempDir()
	for _, tool := range []string{"sh", "find"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s: %v", tool, err)
		}
		if err := os.Symlink(path, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	wrapper := filepath.Join(bin, "scan_wrapper.py")
	py := "import os, sys, time\n" +
		"listdir = os.listdir\n" +
		"def checked(path):\n" +
		"    if str(path).endswith(\"/task\"):\n" +
		"        time.sleep(2)\n" +
		"    return listdir(path)\n" +
		"os.listdir = checked\n" +
		"exec(compile(sys.stdin.read(), \"<scan>\", \"exec\"))\n"
	if err := os.WriteFile(wrapper, []byte(py), 0o644); err != nil {
		t.Fatal(err)
	}
	python3 := "#!/bin/sh\nexec " + python + " " + wrapper + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(python3), 0o755); err != nil {
		t.Fatal(err)
	}
	pid, _ := tcpStdioChild(t)
	fakePauseIncus(t, containerScanArm("env PATH="+bin+" sh"))

	output, err := newContainerScan("c1").result(t.Context())
	if err == nil {
		t.Error("want the exec stopped while the walk hangs")
	}
	path := fmt.Sprintf("/proc/%d/fd/0", pid)
	if got := parseFDValues(output)[path]; got != "TCP" {
		t.Errorf("values[%s] = %q, want TCP from the flushed section", path, got)
	}
}

// TestContainerScanWalkBudgetUnderExecTimeout: the script stops its own walk
// before the exec is killed, or the poll loses the tables the walk reached.
func TestContainerScanWalkBudgetUnderExecTimeout(t *testing.T) {
	seconds, err := strconv.Atoi(containerScanWalkBudget)
	if err != nil {
		t.Fatalf("containerScanWalkBudget = %q: %v", containerScanWalkBudget, err)
	}
	if float64(seconds) >= containerScanTimeout.Seconds() {
		t.Errorf("walk budget %ds, want it below the exec's %v", seconds, containerScanTimeout)
	}
}

// TestContainerScanWalkBudgetStopsTheWalk: a script whose walk budget is spent
// still answers the fd section and prints no tables, so a container whose walk
// would outlast the exec leaves the poll the tables it reached, not nothing.
func TestContainerScanWalkBudgetStopsTheWalk(t *testing.T) {
	if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
		t.Skipf("no user namespaces: %v", err)
	}
	hidden, _, run := hiddenNetnsHolderProc(t, []string{"unshare", "-Urn"}, nil)
	spent := strings.Replace(containerScanScript,
		"deadline = time.monotonic() + "+containerScanWalkBudget,
		"deadline = time.monotonic()", 1)
	if spent == containerScanScript {
		t.Fatal("containerScanScript has no walk deadline to spend")
	}
	output := run(spent)
	if !strings.Contains(output, "== fds") {
		t.Error("want the fd section from a script that stopped its walk")
	}
	for _, conn := range parseNetTableSections(output) {
		if conn.Inode == hidden {
			t.Errorf("a spent budget still walked to the hidden namespace %d", hidden)
		}
	}
	reached := false
	for _, conn := range parseNetTableSections(run(containerScanScript)) {
		if conn.Inode == hidden {
			reached = true
		}
	}
	if !reached {
		t.Errorf("control: the scan with its budget must reach the hidden namespace %d", hidden)
	}
}

// TestDetectReverseShellsDoesNotFlagTheScan: the scan command runs on every
// host every poll, in both its shapes; its own command line must not read as a
// reverse shell.
func TestDetectReverseShellsDoesNotFlagTheScan(t *testing.T) {
	for _, argv := range [][]string{
		{"sh", "-c", containerScanCommand, "coi-scan"},
		{"sh", "-c", containerScanCommand, "coi-scan", "fds"},
	} {
		procs := []Process{{PID: 1, Name: "sh", Command: strings.Join(argv, " "), Argv: argv}}
		if threats := DetectReverseShells(procs); len(threats) != 0 {
			t.Errorf("threats = %+v, want none for the monitor's own scan", threats)
		}
	}
}
