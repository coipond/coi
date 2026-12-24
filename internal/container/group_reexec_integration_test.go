//go:build integration

package container

import (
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

	origExec := reexecExec
	reexecExec = func(path string, argv, env []string) error {
		cmd := exec.Command(path, argv...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		t.Logf("sudo re-exec: %v\n%s", err, out)
		return err
	}
	t.Cleanup(func() { reexecExec = origExec })

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	reexecUnderIncusGroup(sudoPath, cur.Username, exe, environ,
		[]string{"-test.run=^TestReexecHelperProcess$", "-test.v"})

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
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "coi-reexec-env-") {
			t.Errorf("env file left behind: %s", e.Name())
		}
	}
}

// TestMaybeReexecUnderIncusGroup_RealSudo starts from the entry point, so it
// covers what that passes on: the process's own environment and arguments. A
// private mount namespace provides the state the gates look for — the user is
// in incus-admin in /etc/group, but the process does not hold the group.
func TestMaybeReexecUnderIncusGroup_RealSudo(t *testing.T) {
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
		"COI_T_REPORT="+report, "COI_T_SECRET="+execEnvSecret,
		exe, "-test.run=^TestReexecHelperProcess$", "-test.v")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("re-exec chain: %v\n%s", err, out)
	}

	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("the re-executed child never reported: %v", err)
	}
	for _, want := range []string{
		"COI_T_SECRET=" + execEnvSecret + "\n",
		"\n-test.run=^TestReexecHelperProcess$\n-test.v\n",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("child report lacks %q:\n%s", want, data)
		}
	}
}

// TestReexecHelperProcess is the child of the RealSudo tests. Without the
// guard it calls the entry point, which replaces the process. With it, the
// process is the re-executed one, whose environment callerenv's init has
// restored: the helper reports that environment and the command line of its
// parent (sudo).
func TestReexecHelperProcess(t *testing.T) {
	if os.Getenv(callerenv.ReexecGuard) == "" {
		if os.Getenv("COI_T_REPORT") == "" {
			t.Skip("re-exec helper — runs only as the child of the RealSudo tests")
		}
		MaybeReexecUnderIncusGroup()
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
