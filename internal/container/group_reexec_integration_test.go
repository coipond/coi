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

// TestReexecHelperProcess is the re-executed half of
// TestReexecUnderIncusGroup_RealSudo. It runs with the guard and the
// env-file path: callerenv's init has already restored the environment
// before main — in process unless the runner exported a startup variable,
// in which case that init re-executed this process once — so the helper
// only reports the environment it sees and the command line of its parent
// (sudo).
func TestReexecHelperProcess(t *testing.T) {
	if os.Getenv(callerenv.ReexecGuard) == "" {
		t.Skip("re-exec helper — runs only as the re-executed child")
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
