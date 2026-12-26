//go:build integration

package container

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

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
	cmd, _ := inactiveGroupCmd(t, "COI_T_EXIT_HELPER=1", "^TestReexecExitHelperProcess$")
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
	cmd, report := inactiveGroupCmd(t, extraEnv, "^TestReexecHelperProcess$")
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
func inactiveGroupCmd(t *testing.T, extraEnv, testRegex string) (*exec.Cmd, string) {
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

	cmd := exec.Command("sudo", "-n", "unshare", "-m", "sh", "-c",
		`mount --bind "$1" /etc/group && shift && exec "$@"`, "sh", fakeGroup,
		"setpriv", "--reuid", cur.Uid, "--regid", cur.Gid, "--clear-groups",
		"env", "PATH="+tmp+":"+os.Getenv("PATH"), "TMPDIR="+tmp,
		"COI_T_REPORT="+report, extraEnv,
		exe, "-test.run="+testRegex, "-test.v")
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
