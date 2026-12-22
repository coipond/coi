package container

import (
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
)

// captureStderr returns everything fn wrote to stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	fn()
	os.Stderr = stderr
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}

// When the guard env var is set (we've already re-executed) and no env file is
// named, MaybeReexec must short-circuit immediately and never probe or exec —
// the loop backstop.
func TestMaybeReexec_GuardShortCircuits(t *testing.T) {
	t.Setenv(incusGroupReexecGuard, "1")
	t.Setenv(incusGroupReexecEnv, "")

	probed, execed := false, false
	origProbe, origExec := reexecProbe, reexecExec
	reexecProbe = func(_, _ string) bool { probed = true; return true }
	reexecExec = func(_ string, _ []string, _ []string) error { execed = true; return nil }
	t.Cleanup(func() { reexecProbe, reexecExec = origProbe, origExec })

	MaybeReexecUnderIncusGroup()

	if probed {
		t.Error("guard set: must not probe sudo")
	}
	if execed {
		t.Error("guard set: must not re-exec")
	}
}

// The re-exec command line must be exactly:
//
//	sudo -n -u <user> env COI_INCUS_GROUP_REEXEC=1
//	  COI_INCUS_GROUP_REEXEC_ENV=<file> <exe> <original args...>
//
// -n (no prompt), same-user (initgroups activates the group), the guard set to
// prevent recursion, the env file named by path only (no environment value
// goes on argv), and the user's original args preserved verbatim.
func TestBuildReexecArgv(t *testing.T) {
	got := buildReexecArgv("/usr/bin/sudo", "ubuntu", "/usr/local/bin/coi",
		"/tmp/coi-reexec-env-x1", []string{"build", "--slot", "2"})
	want := []string{
		"/usr/bin/sudo", "-n", "-u", "ubuntu",
		"env", "COI_INCUS_GROUP_REEXEC=1", "COI_INCUS_GROUP_REEXEC_ENV=/tmp/coi-reexec-env-x1",
		"/usr/local/bin/coi", "build", "--slot", "2",
	}
	if len(got) != len(want) {
		t.Fatalf("argv length: got %d %v, want %d %v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("argv[%d]: got %q, want %q", i, got[i], want[i])
		}
	}
	// The guard and the env-file path must come before the exe — env treats the
	// first non-assignment word as the command — and the path immediately
	// precede it.
	guardIdx, envIdx, exeIdx := -1, -1, -1
	for i, a := range got {
		switch a {
		case incusGroupReexecGuard + "=1":
			guardIdx = i
		case incusGroupReexecEnv + "=/tmp/coi-reexec-env-x1":
			envIdx = i
		case "/usr/local/bin/coi":
			exeIdx = i
		}
	}
	if guardIdx <= 0 || envIdx <= 0 || exeIdx != envIdx+1 {
		t.Errorf("guard and env path must precede the exe, path immediately before it; guardIdx=%d envIdx=%d exeIdx=%d argv=%v", guardIdx, envIdx, exeIdx, got)
	}
}

// With no args (bare `coi`), argv is just the preamble.
func TestBuildReexecArgv_NoEnvNoArgs(t *testing.T) {
	got := buildReexecArgv("/usr/bin/sudo", "me", "/opt/coi", "/tmp/e", nil)
	want := []string{
		"/usr/bin/sudo", "-n", "-u", "me", "env",
		"COI_INCUS_GROUP_REEXEC=1", "COI_INCUS_GROUP_REEXEC_ENV=/tmp/e", "/opt/coi",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("argv[%d]: got %q, want %q", i, got[i], want[i])
		}
	}
}

// On a host without Incus / the incus-admin group / an active membership (the
// case in this test environment), MaybeReexec must be a best-effort no-op: it
// must never re-exec. This guards the "never make things worse" contract.
func TestMaybeReexec_NoIncusOrGroup_DoesNotExec(t *testing.T) {
	// Ensure the guard is not set so we exercise the real gates.
	t.Setenv(incusGroupReexecGuard, "")

	execed := false
	origProbe, origExec := reexecProbe, reexecExec
	// If the gates somehow pass in this env, the probe returns false so we still
	// don't exec; assert exec is never reached regardless.
	reexecProbe = func(_, _ string) bool { return false }
	reexecExec = func(_ string, _ []string, _ []string) error { execed = true; return nil }
	t.Cleanup(func() { reexecProbe, reexecExec = origProbe, origExec })

	MaybeReexecUnderIncusGroup()

	if execed {
		t.Error("no active incus-admin membership (or no incus/sudo): must not re-exec")
	}
}

// The environment reaches the re-exec through a 0600 file named on argv by
// path: no environment value may appear on any argv word, because sudo stays
// alive for the whole session and any local user can read its command line.
func TestReexecUnderIncusGroup_EnvOffArgv(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	environ := []string{"COI_T_SECRET=" + execEnvSecret, "COI_T_PLAIN=1"}

	var gotPath string
	var gotArgv []string
	var mode os.FileMode
	var content []byte
	origExec := reexecExec
	reexecExec = func(path string, argv, _ []string) error {
		gotPath, gotArgv = path, argv
		for _, e := range environ {
			for _, part := range strings.Split(e, "\n") {
				if part != "" {
					for _, a := range argv {
						if strings.Contains(a, part) {
							t.Errorf("environment value on argv: %q", a)
						}
					}
				}
			}
		}
		var envArg string
		for _, a := range argv {
			if v, ok := strings.CutPrefix(a, incusGroupReexecEnv+"="); ok {
				envArg = v
			}
		}
		if envArg == "" {
			t.Fatal("argv does not name the env file: " + strings.Join(argv, " "))
		}
		fi, err := os.Stat(envArg)
		if err != nil {
			t.Fatalf("env file missing: %v", err)
		}
		mode = fi.Mode()
		content, err = os.ReadFile(envArg)
		if err != nil {
			t.Fatal(err)
		}
		return nil
	}
	t.Cleanup(func() { reexecExec = origExec })

	reexecUnderIncusGroup("/usr/bin/sudo", "ubuntu", "/usr/local/bin/coi", environ, []string{"list"})

	if gotPath != "/usr/bin/sudo" {
		t.Errorf("exec path: got %q, want sudo", gotPath)
	}
	if len(gotArgv) == 0 || gotArgv[len(gotArgv)-1] != "list" {
		t.Errorf("original args must be preserved verbatim: %v", gotArgv)
	}
	if mode.Perm() != 0o600 {
		t.Errorf("env file mode: got %v, want 0600", mode.Perm())
	}
	if want := "COI_T_SECRET=" + execEnvSecret + "\x00"; !strings.Contains(string(content), want) {
		t.Errorf("env file does not hold the entry %q:\n%q", want, content)
	}
}

// When the env file cannot be written (no writable temp dir), the re-exec is
// skipped entirely: no exec, and the caller proceeds with its own environment.
func TestReexecUnderIncusGroup_WriteFailureNoExec(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()+"/missing")
	execed := false
	origExec := reexecExec
	reexecExec = func(_ string, _ []string, _ []string) error { execed = true; return nil }
	t.Cleanup(func() { reexecExec = origExec })

	reexecUnderIncusGroup("/usr/bin/sudo", "me", "/opt/coi", []string{"A=1"}, nil)

	if execed {
		t.Error("env file could not be written: must not re-exec")
	}
}

// When the exec fails, the parent removes the env file: nothing holding the
// environment is left behind.
func TestReexecUnderIncusGroup_ExecFailureRemovesFile(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	var envFile string
	origExec := reexecExec
	reexecExec = func(_ string, argv, _ []string) error {
		for _, a := range argv {
			if v, ok := strings.CutPrefix(a, incusGroupReexecEnv+"="); ok {
				envFile = v
			}
		}
		return errors.New("exec failed")
	}
	t.Cleanup(func() { reexecExec = origExec })

	reexecUnderIncusGroup("/usr/bin/sudo", "me", "/opt/coi", []string{"A=1"}, nil)

	if envFile == "" {
		t.Fatal("argv does not name the env file")
	}
	if _, err := os.Stat(envFile); !os.IsNotExist(err) {
		t.Errorf("env file left behind after exec failure: %v", err)
	}
}

// The re-executed image (guard set, env file named) reads the file, deletes
// it, and re-execs this binary with the saved values applied over sudo's
// environment: saved values win, sudo-only entries (SUDO_USER) survive, the
// guard stays set and the path variable is dropped. Tested through
// MaybeReexecUnderIncusGroup, the real entry point.
func TestRestoreReexecEnv_RoundTrip(t *testing.T) {
	saved := []string{
		"COI_T_SECRET=" + execEnvSecret,
		"COI_T_OVR=caller",
		"COI_T_EMPTY=",
		"COI_T_EQ=a=b=c",
	}
	path, err := writeReexecEnv(saved)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(path) })
	t.Setenv(incusGroupReexecGuard, "1")
	t.Setenv(incusGroupReexecEnv, path)
	t.Setenv("SUDO_USER", "x")
	t.Setenv("COI_T_OVR", "sudo")

	type execCall struct {
		path      string
		argv, env []string
	}
	var calls []execCall
	probed := false
	origProbe, origExec := reexecProbe, reexecExec
	reexecProbe = func(_, _ string) bool { probed = true; return true }
	reexecExec = func(p string, argv, env []string) error {
		calls = append(calls, execCall{p, argv, env})
		return nil
	}
	t.Cleanup(func() { reexecProbe, reexecExec = origProbe, origExec })

	MaybeReexecUnderIncusGroup()

	if probed {
		t.Error("guard set: must not probe sudo")
	}
	if len(calls) != 1 {
		t.Fatalf("expected exactly one exec, got %d", len(calls))
	}
	call := calls[0]
	if exe, err := os.Executable(); err != nil || call.path != exe {
		t.Errorf("exec path: got %q, want this executable", call.path)
	}
	if !reflect.DeepEqual(call.argv, os.Args) {
		t.Errorf("argv: got %v, want %v", call.argv, os.Args)
	}
	env := strings.Join(call.env, "\n")
	for _, want := range []string{
		"COI_T_SECRET=" + execEnvSecret,
		"COI_T_OVR=caller",
		"COI_T_EMPTY=",
		"COI_T_EQ=a=b=c",
		"SUDO_USER=x",
		incusGroupReexecGuard + "=1",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("env missing %q:\n%s", want, env)
		}
	}
	if n := strings.Count(env, "COI_T_OVR="); n != 1 {
		t.Errorf("COI_T_OVR must appear once (sudo's value replaced), got %d:\n%s", n, env)
	}
	if n := strings.Count(env, incusGroupReexecGuard+"="); n != 1 {
		t.Errorf("guard must appear once, got %d:\n%s", n, env)
	}
	if strings.Contains(env, incusGroupReexecEnv+"=") {
		t.Errorf("env-file path variable must not survive into the new env:\n%s", env)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("env file not removed: %v", err)
	}
}

// A group-readable env file is refused: the values could be read by another
// user. The file is left in place (it is not ours to delete on a refusal) and
// the path variable is unset so no later coi retries.
func TestRestoreReexecEnv_RejectsGroupReadableFile(t *testing.T) {
	path, err := writeReexecEnv([]string{"COI_T_SECRET=" + execEnvSecret})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(path) })
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	t.Setenv(incusGroupReexecGuard, "1")
	t.Setenv(incusGroupReexecEnv, path)

	execed := false
	origExec := reexecExec
	reexecExec = func(_ string, _ []string, _ []string) error { execed = true; return nil }
	t.Cleanup(func() { reexecExec = origExec })

	stderr := captureStderr(t, MaybeReexecUnderIncusGroup)

	if execed {
		t.Error("group-readable env file: must not re-exec")
	}
	if !strings.Contains(stderr, "Warning:") {
		t.Errorf("no warning on stderr: %q", stderr)
	}
	if os.Getenv(incusGroupReexecEnv) != "" {
		t.Error("env-file path variable must be unset after a refusal")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("refused file must not be removed: %v", err)
	}
}

// A symlink at the path is refused (O_NOFOLLOW): the caller of the re-exec
// could point it at any file the user can read.
func TestRestoreReexecEnv_RejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := dir + "/target"
	if err := os.WriteFile(target, []byte("COI_T_X=1\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := dir + "/link"
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv(incusGroupReexecGuard, "1")
	t.Setenv(incusGroupReexecEnv, link)

	execed := false
	origExec := reexecExec
	reexecExec = func(_ string, _ []string, _ []string) error { execed = true; return nil }
	t.Cleanup(func() { reexecExec = origExec })

	stderr := captureStderr(t, MaybeReexecUnderIncusGroup)

	if execed {
		t.Error("symlinked env file: must not re-exec")
	}
	if !strings.Contains(stderr, "Warning:") {
		t.Errorf("no warning on stderr: %q", stderr)
	}
	if os.Getenv(incusGroupReexecEnv) != "" {
		t.Error("env-file path variable must be unset after a refusal")
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("symlink target must not be removed: %v", err)
	}
}

// A missing env file (already read, or never written) warns and continues; the
// path variable is unset so a nested coi does not warn again.
func TestRestoreReexecEnv_MissingFile(t *testing.T) {
	t.Setenv(incusGroupReexecGuard, "1")
	t.Setenv(incusGroupReexecEnv, t.TempDir()+"/coi-reexec-env-gone")

	execed := false
	origExec := reexecExec
	reexecExec = func(_ string, _ []string, _ []string) error { execed = true; return nil }
	t.Cleanup(func() { reexecExec = origExec })

	stderr := captureStderr(t, MaybeReexecUnderIncusGroup)

	if execed {
		t.Error("missing env file: must not re-exec")
	}
	if !strings.Contains(stderr, "Warning:") {
		t.Errorf("no warning on stderr: %q", stderr)
	}
	if os.Getenv(incusGroupReexecEnv) != "" {
		t.Error("env-file path variable must be unset after a failure")
	}
}
