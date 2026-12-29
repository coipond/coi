package container

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	rundbg "runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	// Linked as in coi, where its init loads time.Local before callerenv's
	// init runs; without it the TZ case below would pass in-process.
	_ "github.com/BurntSushi/toml"

	"github.com/coipond/coi/internal/callerenv"
	"github.com/coipond/coi/internal/timing"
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
	t.Setenv(callerenv.ReexecGuard, "1")
	t.Setenv(callerenv.ReexecEnvFile, "")
	// An incus that answers "not reachable" passes the first gate; whether
	// the incus-admin gates pass depends on the host.
	fakeBin := t.TempDir()
	fakeIncus := filepath.Join(fakeBin, "incus")
	if err := os.WriteFile(fakeIncus, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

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
		case callerenv.ReexecGuard + "=1":
			guardIdx = i
		case callerenv.ReexecEnvFile + "=/tmp/coi-reexec-env-x1":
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
	t.Setenv(callerenv.ReexecGuard, "")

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
			if v, ok := strings.CutPrefix(a, callerenv.ReexecEnvFile+"="); ok {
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

// When the env file cannot be written — neither the temp dir nor the
// fallback is usable — the re-exec is skipped with a warning naming the
// cause (never an environment value), and the caller proceeds with its own
// environment.
func TestReexecUnderIncusGroup_WriteFailureWarns(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()+"/missing")
	origFallback := reexecEnvFallbackDir
	reexecEnvFallbackDir = t.TempDir() + "/missing-fallback"
	t.Cleanup(func() { reexecEnvFallbackDir = origFallback })

	execed := false
	origExec := reexecExec
	reexecExec = func(_ string, _ []string, _ []string) error { execed = true; return nil }
	t.Cleanup(func() { reexecExec = origExec })

	environ := []string{"COI_T_SECRET=" + execEnvSecret}
	stderr := captureStderr(t, func() {
		reexecUnderIncusGroup("/usr/bin/sudo", "me", "/opt/coi", environ, nil)
	})

	if execed {
		t.Error("env file could not be written: must not re-exec")
	}
	if !strings.Contains(stderr, "Warning:") {
		t.Errorf("no warning on stderr: %q", stderr)
	}
	if !strings.Contains(stderr, "missing-fallback") {
		t.Errorf("warning must name the cause: %q", stderr)
	}
	if strings.Contains(stderr, execEnvSecret) {
		t.Errorf("warning must not print environment values: %q", stderr)
	}
}

// When TMPDIR is not writable, the env file goes to the fallback directory:
// still 0600 and holding the entries; a failed exec still removes it.
func TestReexecUnderIncusGroup_BrokenTmpdirFallsBack(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()+"/missing")
	var envFile string
	var mode os.FileMode
	var content []byte
	var readErr error
	origExec := reexecExec
	reexecExec = func(_ string, argv, _ []string) error {
		for _, a := range argv {
			if v, ok := strings.CutPrefix(a, callerenv.ReexecEnvFile+"="); ok {
				envFile = v
			}
		}
		var fi os.FileInfo
		if fi, readErr = os.Stat(envFile); readErr == nil {
			mode = fi.Mode()
			content, readErr = os.ReadFile(envFile)
		}
		return errors.New("exec failed")
	}
	t.Cleanup(func() { reexecExec = origExec })

	reexecUnderIncusGroup("/usr/bin/sudo", "me", "/opt/coi", []string{"COI_T_X=1"}, nil)

	if envFile == "" {
		t.Fatal("argv does not name the env file")
	}
	if readErr != nil {
		t.Fatalf("env file in the fallback dir: %v", readErr)
	}
	if filepath.Dir(envFile) != reexecEnvFallbackDir {
		t.Errorf("env file not in the fallback dir: %s", envFile)
	}
	if mode.Perm() != 0o600 {
		t.Errorf("env file mode: got %v, want 0600", mode.Perm())
	}
	if !strings.Contains(string(content), "COI_T_X=1\x00") {
		t.Errorf("env file does not hold the entry: %q", content)
	}
	if _, err := os.Stat(envFile); !os.IsNotExist(err) {
		t.Errorf("env file left behind after exec failure: %v", err)
	}
}

// assertNoReexecEnvFile fails when dir holds a re-exec env file.
func assertNoReexecEnvFile(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "coi-reexec-env-") {
			t.Errorf("env file left behind: %s", e.Name())
		}
	}
}

// fakeSudoScript writes a sudo stand-in: the probe call (`-n -u <user> env
// true`) succeeds, any other call runs body.
func fakeSudoScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sudo")
	script := "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = true ] && exit 0; done\n" + body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// A sudo whose probe passes but whose real call fails must not leave the
// env file behind: the parent waits for sudo, removes the file, and
// reports sudo's exit code.
func TestReexecUnderIncusGroup_FailedSudoRemovesFile(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	fakeSudo := fakeSudoScript(t, "exit 3")
	if !reexecProbe(fakeSudo, "me") {
		t.Fatal("the fake sudo's probe call must pass: the case is a probe that passes")
	}

	code, ran := reexecUnderIncusGroup(fakeSudo, "me", "/opt/coi",
		[]string{"COI_T_SECRET=" + execEnvSecret}, nil)

	if !ran {
		t.Error("sudo ran and failed: the re-exec must count as run")
	}
	if code != 3 {
		t.Errorf("exit code: got %d, want 3 (sudo's)", code)
	}
	assertNoReexecEnvFile(t, tmp)
}

// The parent waits for sudo, removes the env file however sudo ends, and
// maps sudo's outcome to the exit code the caller must exit with.
func TestReexecUnderIncusGroup_SudoOutcomes(t *testing.T) {
	cases := []struct {
		name string
		body string // the fake sudo's real call
		code int    // wanted exit code
		ran  bool
	}{
		{"success", "exit 0", 0, true},
		{"killed by a signal", "kill -KILL $$", 137, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			fakeSudo := fakeSudoScript(t, tc.body)

			code, ran := reexecUnderIncusGroup(fakeSudo, "me", "/opt/coi", []string{"A=1"}, nil)

			if ran != tc.ran || code != tc.code {
				t.Errorf("got code %d ran %v, want %d %v", code, ran, tc.code, tc.ran)
			}
			assertNoReexecEnvFile(t, tmp)
		})
	}
}

// A signal aimed at the waiting parent must reach sudo: the parent forwards
// it and survives to remove the env file, reporting sudo's exit code. The
// fake sudo signals the parent and then waits to be forwarded the same
// signal back (`wait` lets the trap run at once); without forwarding it runs
// to the sleep's end and exits 0.
func TestReexecUnderIncusGroup_SignalsToParent(t *testing.T) {
	for _, sig := range []string{"INT", "TERM", "HUP", "QUIT"} {
		t.Run("SIG"+sig, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			fakeSudo := fakeSudoScript(t, "trap 'exit 9' "+sig+"\nkill -"+sig+
				" $PPID\nsleep 3 &\nwait\nexit 0")

			code, ran := reexecUnderIncusGroup(fakeSudo, "me", "/opt/coi", []string{"A=1"}, nil)

			if !ran || code != 9 {
				t.Errorf("got code %d ran %v, want 9 true (the forwarded signal ended sudo)", code, ran)
			}
			assertNoReexecEnvFile(t, tmp)
		})
	}
}

// The child must start with default dispositions for the signals the waiter
// catches: an ignored disposition survives execve, sudo keeps it, and the
// re-executed coi would shrug off Ctrl+C and kill for its whole session.
func TestReexecExec_ChildSignalDisposition(t *testing.T) {
	report := filepath.Join(t.TempDir(), "sigign")
	fakeSudo := fakeSudoScript(t, "grep SigIgn /proc/self/status > "+report)

	err := reexecExec(fakeSudo, []string{fakeSudo}, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		t.Fatalf("no SigIgn line: %q", data)
	}
	mask, err := strconv.ParseUint(fields[1], 16, 64)
	if err != nil {
		t.Fatalf("bad SigIgn: %q", data)
	}
	// SIGHUP, SIGINT, SIGQUIT (bits 0-2) and SIGTERM (bit 14).
	const caught = 1<<0 | 1<<1 | 1<<2 | 1<<14
	if mask&caught != 0 {
		t.Errorf("the child inherited ignored signals (SigIgn=%s): the waiter must catch, not ignore", fields[1])
	}
}

// The child runs on this process's own stdin, stdout and stderr and with
// the given environment: the re-executed coi must see the user's terminal
// and environment, as when this process was sudo.
func TestReexecExec_ChildStdioAndEnv(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in")
	out := filepath.Join(dir, "out")
	errFile := filepath.Join(dir, "err")
	if err := os.WriteFile(in, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{out, errFile} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fin, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	fout, err := os.OpenFile(out, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	ferr, err := os.OpenFile(errFile, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	origIn, origOut, origErr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = fin, fout, ferr
	defer func() {
		os.Stdin, os.Stdout, os.Stderr = origIn, origOut, origErr
		fin.Close()
		fout.Close()
		ferr.Close()
	}()

	fakeSudo := fakeSudoScript(t, "read -r line\n"+
		"printf 'out:%s\\n' \"$line\"\n"+
		"printf 'err:%s\\n' \"$line\" >&2\n"+
		"printf 'env:%s\\n' \"$COI_T_MARK\"")
	err = reexecExec(fakeSudo, []string{fakeSudo}, []string{"PATH=/usr/bin:/bin", "COI_T_MARK=xyz"})
	if err != nil {
		t.Fatal(err)
	}

	gotOut, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotOut) != "out:hello\nenv:xyz\n" {
		t.Errorf("stdout/env: got %q, want the stdin line and the env value echoed back", gotOut)
	}
	gotErr, err := os.ReadFile(errFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotErr) != "err:hello\n" {
		t.Errorf("stderr: got %q, want the stdin line echoed back", gotErr)
	}
}

// When sudo cannot be started at all, the file is removed and the caller
// proceeds with its own environment.
func TestReexecUnderIncusGroup_SudoStartFailureRemovesFile(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	code, ran := reexecUnderIncusGroup(filepath.Join(t.TempDir(), "no-sudo"), "me", "/opt/coi",
		[]string{"A=1"}, nil)

	if ran || code != 0 {
		t.Errorf("sudo missing: got code %d ran %v, want 0 false", code, ran)
	}
	assertNoReexecEnvFile(t, tmp)
}

// A signal the caller started with ignored must stay ignored in the child:
// SIGHUP ignored is nohup's protection, and SIGINT ignored is what a
// non-interactive shell hands a backgrounded command — catching it before
// the child starts would strip that protection and let Ctrl+C kill a
// backgrounded coi. The waiter still catches and forwards a SIGINT even
// then; TestReexecExec_IgnoredSigintReachesChild covers that half.
// Go reads the inherited disposition at process start, so each case runs
// the waiter in a fresh helper process. A shell trap sets the ignore for
// it: signal.Reset does not undo signal.Ignore, so ignoring a signal in the
// test process would leak into every later test.
func TestReexecExec_InheritedIgnoredSignal(t *testing.T) {
	cases := []struct {
		sig string // signal name, for the shell trap and the subtest
		bit uint64 // the signal's bit in the SigIgn mask
		why string // what losing the ignore in the child breaks
	}{
		{"HUP", 1, "the waiter must leave nohup's ignored SIGHUP alone"},
		{"INT", 2, "a backgrounded coi must keep the shell's ignored SIGINT, else Ctrl+C kills it"},
	}
	for _, tc := range cases {
		t.Run("SIG"+tc.sig, func(t *testing.T) {
			report := filepath.Join(t.TempDir(), "sigign")
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("/bin/sh", "-c", `trap "" `+tc.sig+`; exec "$0" "$@"`,
				exe, "-test.run=^TestReexecIgnoredSignalHelperProcess$", "-test.v")
			cmd.Env = []string{reexecHelperMarker + "=1", "COI_T_REPORT=" + report, "PATH=/usr/bin:/bin"}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("helper failed: %v\n%s", err, out)
			}
			data, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			fields := strings.Fields(string(data))
			if len(fields) != 2 {
				t.Fatalf("no SigIgn line: %q", data)
			}
			mask, err := strconv.ParseUint(fields[1], 16, 64)
			if err != nil {
				t.Fatalf("bad SigIgn: %q", fields[1])
			}
			if mask&tc.bit == 0 {
				t.Errorf("child does not ignore SIG%s (SigIgn=%s): %s", tc.sig, fields[1], tc.why)
			}
		})
	}
}

// TestReexecIgnoredSignalHelperProcess is the waiter half of
// TestReexecExec_InheritedIgnoredSignal: it starts with the signal the
// parent's shell trap ignored and reports the fake sudo child's inherited
// dispositions.
func TestReexecIgnoredSignalHelperProcess(t *testing.T) {
	if os.Getenv(reexecHelperMarker) == "" {
		t.Skip("re-exec helper — runs only when started by TestReexecExec_InheritedIgnoredSignal")
	}
	report := os.Getenv("COI_T_REPORT")
	if report == "" {
		t.Fatal("COI_T_REPORT must be set")
	}
	fakeSudo := fakeSudoScript(t, "grep SigIgn /proc/self/status > "+report)
	if err := reexecExec(fakeSudo, []string{fakeSudo}, []string{"PATH=/usr/bin:/bin"}); err != nil {
		t.Fatal(err)
	}
}

// The card's scenario in the unit lane, which CI runs: a waiter started
// with SIGINT ignored — a script's background job — must still answer a
// kill -INT to its pid: it forwards the signal and the child, one that
// takes SIGINT over as run, shell or audit --follow do, receives it. The
// fake sudo is a Go helper because a shell cannot trap a signal it
// inherited ignored; the real-sudo version of this scenario is
// TestReexecUnderIncusGroup_RealSudoSigint in the integration tier.
func TestReexecExec_IgnoredSigintReachesChild(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "waiter")
	markFile := filepath.Join(dir, "sudo")
	gotFile := filepath.Join(dir, "got")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", `trap "" INT; exec "$0" "$@"`,
		exe, "-test.run=^TestReexecSigintWaiterHelperProcess$", "-test.v")
	cmd.Env = []string{
		reexecHelperMarker + "=1", "PATH=/usr/bin:/bin",
		"COI_T_PID=" + pidFile, "COI_T_MARK=" + markFile, "COI_T_GOT=" + gotFile,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killChain := func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	t.Cleanup(killChain)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	waiterPid, err := strconv.Atoi(strings.TrimSpace(waitForFile(t, pidFile, 30*time.Second)))
	if err != nil {
		t.Fatalf("bad waiter pid: %v", err)
	}
	waitForFile(t, markFile, 30*time.Second)
	if err := syscall.Kill(waiterPid, syscall.SIGINT); err != nil {
		t.Fatalf("signalling the waiter: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the waiter exited with an error: %v\n%s", err, out)
		}
	case <-time.After(15 * time.Second):
		killChain()
		<-done
		t.Fatalf("the SIGINT did not reach the fake sudo: the waiter is still running\n%s", out)
	}
	if _, err := os.Stat(gotFile); err != nil {
		t.Errorf("the fake sudo never reported the SIGINT: %v\n%s", err, out)
	}
}

// waitForFile polls path until it exists with content and returns that
// content: os.WriteFile creates the file before writing it, so existence
// alone can read an empty file.
func waitForFile(t *testing.T, path string, d time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
			return string(data)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared with content", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestReexecSigintWaiterHelperProcess is the waiter half of
// TestReexecExec_IgnoredSigintReachesChild: it reports its pid and runs
// reexecExec; the forwarded SIGINT is what ends the fake sudo and so the
// wait.
func TestReexecSigintWaiterHelperProcess(t *testing.T) {
	if os.Getenv(reexecHelperMarker) == "" {
		t.Skip("re-exec helper — runs only when started by TestReexecExec_IgnoredSigintReachesChild")
	}
	if err := os.WriteFile(os.Getenv("COI_T_PID"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{
		"PATH=/usr/bin:/bin", reexecHelperMarker + "=1",
		"COI_T_MARK=" + os.Getenv("COI_T_MARK"), "COI_T_GOT=" + os.Getenv("COI_T_GOT"),
	}
	err = reexecExec(exe, []string{exe, "-test.run=^TestReexecSigintFakeSudoHelperProcess$", "-test.v"}, env)
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 9 {
		t.Fatalf("fake sudo: got %v, want exit code 9 (the forwarded SIGINT ended it)", err)
	}
}

// TestReexecSigintFakeSudoHelperProcess is the fake sudo of
// TestReexecExec_IgnoredSigintReachesChild: a stand-in for the
// re-executed coi that takes SIGINT over, marks that it is up, and ends
// with code 9 when the waiter forwards the SIGINT.
func TestReexecSigintFakeSudoHelperProcess(t *testing.T) {
	if os.Getenv("COI_T_GOT") == "" {
		t.Skip("re-exec helper — runs only when started by TestReexecExec_IgnoredSigintReachesChild")
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT)
	if err := os.WriteFile(os.Getenv("COI_T_MARK"), []byte("up\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sigs:
		if err := os.WriteFile(os.Getenv("COI_T_GOT"), []byte("sigint\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Exit(9)
	case <-time.After(30 * time.Second):
		t.Fatal("no SIGINT reached the fake sudo")
	}
}

// When sudo cannot be started the waiter returns early and coi goes on
// with its own environment, so the signals it caught must be released
// again: SIGINT has to end the process, as it would without the re-exec.
func TestReexecExec_StartFailureRestoresSignals(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestReexecStartFailureHelperProcess$", "-test.v")
	cmd.Env = []string{
		reexecHelperMarker + "=1",
		"COI_T_REPORT=" + ready,
		"COI_T_MISSING=" + filepath.Join(dir, "no-sudo"),
		"PATH=/usr/bin:/bin",
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatal("helper never reported: reexecExec did not return after the start failure")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The wait is over: the default handling must be back.
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("helper exited cleanly on SIGINT: %v", err)
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || ws.Signal() != syscall.SIGINT {
			t.Errorf("helper on SIGINT: got %v, want killed by SIGINT", ee)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Error("SIGINT after a failed sudo start did not end the process: the waiter left its signal handler behind")
	}
}

// TestReexecStartFailureHelperProcess is the waiter half of
// TestReexecExec_StartFailureRestoresSignals: sudo cannot be started, the
// waiter returns, and the process goes on — it must then die on SIGINT.
func TestReexecStartFailureHelperProcess(t *testing.T) {
	if os.Getenv(reexecHelperMarker) == "" {
		t.Skip("re-exec helper — runs only when started by TestReexecExec_StartFailureRestoresSignals")
	}
	ready := os.Getenv("COI_T_REPORT")
	missing := os.Getenv("COI_T_MISSING")
	if ready == "" || missing == "" {
		t.Fatal("COI_T_REPORT and COI_T_MISSING must be set")
	}
	if err := reexecExec(missing, []string{missing}, nil); err == nil {
		t.Fatal("reexecExec with a missing binary must fail to start")
	}
	if err := os.WriteFile(ready, []byte("waiter done\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Second)
}

// reexecHelperMarker marks a re-exec helper process: a child the test
// binary re-runs itself to exercise one half of the re-exec in a real
// process. It gates TestRestoreReexecHelperProcess,
// TestReexecIgnoredSignalHelperProcess and
// TestReexecStartFailureHelperProcess; each skips unless it is set.
const reexecHelperMarker = "COI_T_REEXEC_HELPER"

// TestRestoreReexecEnv_RealProcess runs the child side of the re-exec in a
// real process: the helper starts with the guard and an env file, and
// callerenv's init restores the saved environment. COI_TIMING_DEBUG, read
// by a later package init, takes effect without another process start; TZ
// and GOMEMLIMIT, consumed before callerenv's init, take effect only
// through the final re-exec.
func TestRestoreReexecEnv_RealProcess(t *testing.T) {
	const memLimit = 10485760 // 10 MiB, applied only by a fresh process start
	cases := []struct {
		name     string
		saved    []string
		timing   bool
		memlimit string
		tzone    string
		reexec   bool
	}{
		{
			name:   "init-read variable applies in-process",
			saved:  []string{"COI_T_PLAIN=x", "COI_TIMING_DEBUG=1"},
			timing: true,
		},
		{
			name:   "timezone re-execs",
			saved:  []string{"COI_T_PLAIN=x", "TZ=Asia/Kolkata"},
			tzone:  "+0530",
			reexec: true,
		},
		{
			name:     "exec-read variable re-execs",
			saved:    []string{"COI_T_PLAIN=x", "GOMEMLIMIT=10485760"},
			memlimit: strconv.Itoa(memLimit),
			reexec:   true,
		},
		{
			name:  "plain variable applies in-process",
			saved: []string{"COI_T_PLAIN=x"},
		},
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			report := filepath.Join(dir, "report")
			envFile, err := writeReexecEnv(tc.saved)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe, "-test.run=^TestRestoreReexecHelperProcess$", "-test.v")
			cmd.Env = []string{
				callerenv.ReexecGuard + "=1",
				callerenv.ReexecEnvFile + "=" + envFile,
				reexecHelperMarker + "=1",
				"COI_T_REPORT=" + report,
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("helper failed: %v\n%s", err, out)
			}
			data, err := os.ReadFile(report)
			if err != nil {
				t.Fatalf("helper never reported: %v", err)
			}
			seen := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				k, v, _ := strings.Cut(line, "=")
				seen[k] = v
			}
			if seen["value"] != "x" {
				t.Errorf("COI_T_PLAIN: got %q, want x", seen["value"])
			}
			if seen["timing"] != strconv.FormatBool(tc.timing) {
				t.Errorf("timing.Enabled(): got %q, want %v", seen["timing"], tc.timing)
			}
			if tc.memlimit != "" && seen["memlimit"] != tc.memlimit {
				t.Errorf("GOMEMLIMIT: got %q, want %s (only a fresh process start applies it)", seen["memlimit"], tc.memlimit)
			}
			if tc.memlimit == "" && seen["memlimit"] == strconv.Itoa(memLimit) {
				t.Errorf("GOMEMLIMIT must not be applied without a re-exec")
			}
			if tc.tzone != "" && seen["tzone"] != tc.tzone {
				t.Errorf("TZ: got zone offset %q, want %s (the restored zone must be the one resolved)", seen["tzone"], tc.tzone)
			}
			if seen["reexeced"] != strconv.FormatBool(tc.reexec) {
				t.Errorf("final re-exec: got %q, want %v", seen["reexeced"], tc.reexec)
			}
			if seen["guard"] != "1" {
				t.Errorf("guard: got %q, want 1", seen["guard"])
			}
			if seen["envpathvar"] != "" {
				t.Errorf("env-file path variable must be dropped: got %q", seen["envpathvar"])
			}
			if _, err := os.Stat(envFile); !os.IsNotExist(err) {
				t.Errorf("env file left behind: %v", err)
			}
		})
	}
}

// TestRestoreReexecHelperProcess is the re-executed half of
// TestRestoreReexecEnv_RealProcess. It runs only when that test starts it
// (marker set). callerenv's init has already restored the saved
// environment, through one more exec when a startup variable differed; the
// helper only reports what the process sees.
func TestRestoreReexecHelperProcess(t *testing.T) {
	if os.Getenv(reexecHelperMarker) == "" {
		t.Skip("re-exec helper — runs only when started by TestRestoreReexecEnv_RealProcess")
	}
	reportPath := os.Getenv("COI_T_REPORT")
	if reportPath == "" {
		t.Fatal("COI_T_REPORT must be set")
	}
	// /proc/self/environ is what the last exec received: it names the env
	// file unless callerenv re-executed this process.
	execEnviron, err := os.ReadFile("/proc/self/environ")
	if err != nil {
		t.Fatal(err)
	}
	// SetMemoryLimit(-1) reports the live limit without changing it in any
	// way that matters here: the helper exits right after.
	report := "timing=" + strconv.FormatBool(timing.Enabled()) +
		"\ntzone=" + time.Now().Format("-0700") +
		"\nmemlimit=" + strconv.FormatInt(rundbg.SetMemoryLimit(-1), 10) +
		"\nreexeced=" + strconv.FormatBool(!strings.Contains(string(execEnviron), callerenv.ReexecEnvFile+"=")) +
		"\nvalue=" + os.Getenv("COI_T_PLAIN") +
		"\nguard=" + os.Getenv(callerenv.ReexecGuard) +
		"\nenvpathvar=" + os.Getenv(callerenv.ReexecEnvFile) + "\n"
	if err := os.WriteFile(reportPath, []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
}
