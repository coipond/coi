//go:build integration

package container

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coipond/coi/internal/callerenv"
)

// TestReexecUnderIncusGroup_RealSudo runs the real sudo re-exec end to end:
// the environment reaches the re-executed image through the env file, no
// forwarded value appears on sudo's command line, and the env file is gone
// afterwards. Skipped when passwordless `sudo -n -u <user>` is not available.
func TestReexecUnderIncusGroup_RealSudo(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	sudoPath, err := exec.LookPath("sudo")
	if err != nil {
		t.Skip("sudo not installed")
	}
	if !reexecProbe(sudoPath, cur.Username) {
		t.Skip("passwordless `sudo -n -u <user> env true` not available")
	}

	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	report := filepath.Join(tmp, "report")

	// COI_T_REPORT survives only through the env file: sudo's env_reset strips
	// it, so the helper reporting proves the restore ran and merged the file.
	environ := append(os.Environ(), "COI_T_SECRET="+execEnvSecret, "COI_T_REPORT="+report)

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	code, ran := reexecUnderIncusGroup(sudoPath, cur.Username, exe, environ,
		[]string{"-test.run=^TestReexecHelperProcess$", "-test.v"})
	if !ran || code != 0 {
		t.Fatalf("sudo re-exec: got code %d ran %v, want 0 true", code, ran)
	}

	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("helper never reported (the environment did not survive the re-exec): %v", err)
	}
	envPart, cmdlinePart, ok := strings.Cut(string(data), "=== PPID-CMDLINE ===")
	if !ok {
		t.Fatalf("malformed helper report:\n%s", data)
	}
	if !strings.Contains(envPart, "COI_T_SECRET="+execEnvSecret) {
		t.Error("the secret did not reach the re-executed environment")
	}
	if !strings.Contains(envPart, "COI_T_REPORT="+report) {
		t.Error("the saved environment was not restored")
	}
	for _, part := range strings.Split(execEnvSecret, "\n") {
		if part != "" && strings.Contains(cmdlinePart, part) {
			t.Errorf("environment value on sudo's command line:\n%s", cmdlinePart)
		}
	}
	if strings.Contains(cmdlinePart, "COI_T_SECRET") || strings.Contains(cmdlinePart, "COI_T_REPORT") {
		t.Errorf("forwarded variable on sudo's command line:\n%s", cmdlinePart)
	}
	assertNoReexecEnvFile(t, tmp)
}

// The entry point passes on the process's own environment and arguments.
func TestMaybeReexecUnderIncusGroup_RealSudo(t *testing.T) {
	report := runWithInactiveGroup(t, "COI_T_SECRET="+execEnvSecret)
	for _, want := range []string{
		"COI_T_SECRET=" + execEnvSecret + "\n",
		"\n-test.run=^TestReexecHelperProcess$\n-test.v\n",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("child report lacks %q:\n%s", want, report)
		}
	}
}

// The guard alone stops the entry point: every other gate would let this
// process re-execute.
func TestMaybeReexecUnderIncusGroup_RealSudoGuardStops(t *testing.T) {
	report := runWithInactiveGroup(t, callerenv.ReexecGuard+"=1")
	if strings.Contains(report, callerenv.ReexecEnvFile) {
		t.Errorf("guard set, but the process re-executed through sudo:\n%s", report)
	}
}

// The entry point exits with the re-executed coi's non-zero code and does
// not continue the command: the re-exec already ran it.
func TestMaybeReexecUnderIncusGroup_RealSudoExitCode(t *testing.T) {
	cmd, _ := inactiveGroupCmd(t, "^TestReexecExitHelperProcess$", "COI_T_EXIT_HELPER=1")
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 5 {
		t.Fatalf("entry point exit: got %v, want exit code 5\n%s", err, out)
	}
}

// runWithInactiveGroup runs TestReexecHelperProcess with extraEnv and returns
// its report.
func runWithInactiveGroup(t *testing.T, extraEnv string) string {
	t.Helper()
	cmd, report := inactiveGroupCmd(t, "^TestReexecHelperProcess$", extraEnv)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("helper never reported: %v", err)
	}
	return string(data)
}

// inactiveGroupCmd builds the test binary running testRegex with extraEnv
// inside a private mount namespace that provides the state the entry point
// looks for: the user is in incus-admin in /etc/group, but the process does
// not hold the group. The second result is the report path the helper
// receives as COI_T_REPORT.
func inactiveGroupCmd(t *testing.T, testRegex string, extraEnv ...string) (*exec.Cmd, string) {
	t.Helper()
	if os.Getenv(callerenv.ReexecGuard) != "" {
		t.Skip("already re-executed: the guard stops the entry point")
	}
	cur, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if exec.Command("sudo", "-n", "unshare", "-m", "setpriv", "--version").Run() != nil {
		t.Skip("passwordless sudo with unshare and setpriv not available")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	report := filepath.Join(tmp, "report")
	groups, err := os.ReadFile("/etc/group")
	if err != nil {
		t.Fatal(err)
	}
	groupFile := "incus-admin:x:59999:" + cur.Username + "\n"
	for _, line := range strings.SplitAfter(string(groups), "\n") {
		if !strings.HasPrefix(line, "incus-admin:") {
			groupFile += line
		}
	}
	fakeGroup := filepath.Join(tmp, "group")
	if err := os.WriteFile(fakeGroup, []byte(groupFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "incus"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	argv := append([]string{
		"sudo", "-n", "unshare", "-m", "sh", "-c",
		`mount --bind "$1" /etc/group && shift && exec "$@"`, "sh", fakeGroup,
		"setpriv", "--reuid", cur.Uid, "--regid", cur.Gid, "--clear-groups",
		"env", "PATH=" + tmp + ":" + os.Getenv("PATH"), "TMPDIR=" + tmp,
		"COI_T_REPORT=" + report,
	}, extraEnv...)
	argv = append(argv, exe, "-test.run="+testRegex, "-test.v")
	cmd := exec.Command(argv[0], argv[1:]...)
	return cmd, report
}

// TestReexecHelperProcess is the child of the RealSudo tests. It calls the
// entry point, which waits and exits in a process without the guard and
// returns in one with it, then reports the environment callerenv's init has
// restored and the command line of its parent (sudo in a re-executed
// process).
func TestReexecHelperProcess(t *testing.T) {
	if os.Getenv(callerenv.ReexecGuard) == "" && os.Getenv("COI_T_REPORT") == "" {
		t.Skip("re-exec helper — runs only as the child of the RealSudo tests")
	}
	MaybeReexecUnderIncusGroup()
	if os.Getenv(callerenv.ReexecGuard) == "" {
		t.Fatal("the entry point did not re-execute")
	}
	report := os.Getenv("COI_T_REPORT")
	if report == "" {
		t.Fatal("COI_T_REPORT missing: the saved environment was not restored")
	}
	cmdline, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getppid()) + "/cmdline")
	if err != nil {
		t.Fatalf("cannot read parent cmdline: %v", err)
	}
	text := "=== ENV ===\n" + strings.Join(os.Environ(), "\n") +
		"\n=== PPID-CMDLINE ===\n" + strings.ReplaceAll(string(cmdline), "\x00", "\n")
	if err := os.WriteFile(report, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestReexecExitHelperProcess is the child of
// TestMaybeReexecUnderIncusGroup_RealSudoExitCode. The re-executed half
// exits 5; the half that ran the re-exec must carry that code out.
func TestReexecExitHelperProcess(t *testing.T) {
	if os.Getenv("COI_T_EXIT_HELPER") == "" {
		t.Skip("re-exec exit-code helper — runs only when started by the ExitCode test")
	}
	MaybeReexecUnderIncusGroup()
	if os.Getenv(callerenv.ReexecGuard) == "" {
		t.Fatal("the entry point did not re-execute")
	}
	os.Exit(5)
}

// A script that stops coi with SIGINT to its pid must stop the command even
// when it started coi as a background job: a non-interactive shell hands a
// backgrounded command an ignored SIGINT, so the waiter must take SIGINT
// over from that ignore and pass it on through sudo. Without that the
// waiter waits for a sudo that never ends and the test times out.
func TestReexecUnderIncusGroup_RealSudoSigint(t *testing.T) {
	dir := t.TempDir()
	waiterFile := filepath.Join(dir, "waiter")
	childFile := filepath.Join(dir, "child")
	gotFile := filepath.Join(dir, "got")
	inner, _ := inactiveGroupCmd(t, "^TestReexecSigintHelperProcess$",
		"COI_T_WAITER="+waiterFile, "COI_T_CHILD="+childFile, "COI_T_GOT="+gotFile)
	// The trap makes SIGINT ignored here and exec keeps the ignore across
	// every execve below it, as `coi ... &` in a script does.
	cmd := exec.Command("/bin/sh", append([]string{"-c", `trap "" INT; exec "$@"`, "sh"},
		inner.Args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killChain := func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	waiterPid, err := strconv.Atoi(strings.TrimSpace(waitForFile(t, waiterFile, 30*time.Second)))
	if err != nil {
		killChain()
		t.Fatalf("bad waiter pid: %v", err)
	}
	waitForFile(t, childFile, 30*time.Second)
	if err := syscall.Kill(waiterPid, syscall.SIGINT); err != nil {
		killChain()
		t.Fatalf("signalling the waiter: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the chain exited with an error: %v\n%s", err, out)
		}
	case <-time.After(15 * time.Second):
		killChain()
		t.Fatalf("the SIGINT did not reach the re-executed coi: the chain is still running\n%s", out)
	}
	if _, err := os.Stat(gotFile); err != nil {
		t.Errorf("the re-executed coi never reported the SIGINT: %v\n%s", err, out)
	}
}

// waitForFile polls path until it exists and returns its contents.
func waitForFile(t *testing.T, path string, d time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		if data, err := os.ReadFile(path); err == nil {
			return string(data)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestReexecSigintHelperProcess is the two halves of
// TestReexecUnderIncusGroup_RealSudoSigint: without the guard it reports
// its own pid and re-executes (the waiter); re-executed it reports that
// it is live and then waits for the SIGINT the test sends to the waiter.
func TestReexecSigintHelperProcess(t *testing.T) {
	waiter := os.Getenv("COI_T_WAITER")
	if waiter == "" {
		t.Skip("re-exec SIGINT helper — runs only when started by TestReexecUnderIncusGroup_RealSudoSigint")
	}
	if os.Getenv(callerenv.ReexecGuard) == "" {
		if err := os.WriteFile(waiter, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			t.Fatal(err)
		}
		MaybeReexecUnderIncusGroup()
		t.Fatal("the entry point did not re-execute")
		return
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT)
	if err := os.WriteFile(os.Getenv("COI_T_CHILD"), []byte("live\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sigs:
		if err := os.WriteFile(os.Getenv("COI_T_GOT"), []byte("sigint\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no SIGINT reached the re-executed half")
	}
}
