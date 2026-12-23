package container

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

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
			if v, ok := strings.CutPrefix(a, incusGroupReexecEnv+"="); ok {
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
// it, and applies the saved values over its own environment in-process:
// saved values win, sudo-only entries (SUDO_USER) survive, the guard stays
// set and the path variable is dropped. No second exec happens unless a
// startup variable differs. Tested through MaybeReexecUnderIncusGroup, the
// real entry point.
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
	for _, e := range saved {
		name, _, _ := strings.Cut(e, "=")
		t.Setenv(name, "")
	}
	t.Setenv("COI_T_OVR", "sudo")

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
		t.Error("no startup variable differs: must not re-exec")
	}
	if got := os.Getenv("COI_T_SECRET"); got != execEnvSecret {
		t.Errorf("COI_T_SECRET: got %q, want the saved value", got)
	}
	if got := os.Getenv("COI_T_OVR"); got != "caller" {
		t.Errorf("COI_T_OVR: got %q, want the saved value to win", got)
	}
	if got, ok := os.LookupEnv("COI_T_EMPTY"); !ok || got != "" {
		t.Errorf("COI_T_EMPTY: got %q (set=%v), want set and empty", got, ok)
	}
	if got := os.Getenv("COI_T_EQ"); got != "a=b=c" {
		t.Errorf("COI_T_EQ: got %q, want the saved value", got)
	}
	if got := os.Getenv("SUDO_USER"); got != "x" {
		t.Errorf("SUDO_USER must survive: got %q", got)
	}
	if got := os.Getenv(incusGroupReexecGuard); got != "1" {
		t.Errorf("guard: got %q, want 1", got)
	}
	if got := os.Getenv(incusGroupReexecEnv); got != "" {
		t.Errorf("env-file path variable must be dropped: got %q", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("env file not removed: %v", err)
	}
}

// A variable consumed before the pre-run — by the Go runtime, net/http,
// coi's package inits, glibc or the dynamic loader — can only be applied by
// a fresh process: a difference forces one final re-exec. Everything else
// applies in-process. Tested through MaybeReexecUnderIncusGroup, the real
// entry point.
func TestRestoreReexecEnv_StartupVarReexecs(t *testing.T) {
	cases := []struct {
		name  string
		saved []string // entries in the saved env file
		cur   []string // entries in the current env; unlisted startup names are unset
		execs int
	}{
		{"GOMAXPROCS differs", []string{"GOMAXPROCS=4"}, nil, 1},
		{"GOGC differs", []string{"GOGC=50"}, nil, 1},
		{"GOMEMLIMIT differs", []string{"GOMEMLIMIT=1MiB"}, nil, 1},
		{"GOTRACEBACK differs", []string{"GOTRACEBACK=crash"}, nil, 1},
		{"GODEBUG differs", []string{"GODEBUG=gctrace=1"}, nil, 1},
		{"DEBUG_HTTP2_GOROUTINES differs", []string{"DEBUG_HTTP2_GOROUTINES=1"}, nil, 1},
		{"COI_TIMING_DEBUG differs", []string{"COI_TIMING_DEBUG=1"}, nil, 1},
		{"COI_TIMING_DEBUG_JSON differs", []string{"COI_TIMING_DEBUG_JSON=/tmp/t.json"}, nil, 1},
		{"COI_NFT_DEBUG differs", []string{"COI_NFT_DEBUG=1"}, nil, 1},
		{"GLIBC_TUNABLES differs", []string{"GLIBC_TUNABLES=glibc.cpu.hwcaps=-avx"}, nil, 1},
		{"LD_LIBRARY_PATH differs", []string{"LD_LIBRARY_PATH=/opt/lib"}, nil, 1},
		{"LD_DEBUG differs", []string{"LD_DEBUG=statistics"}, nil, 1},
		{"MALLOC_ARENA_MAX differs", []string{"MALLOC_ARENA_MAX=2"}, nil, 1},
		{"TZ set over unset", []string{"TZ=America/New_York"}, nil, 1},
		{"TZ empty over unset", []string{"TZ="}, nil, 1},
		{"TZ differs", []string{"TZ=UTC"}, []string{"TZ=Europe/Warsaw"}, 1},
		{"startup var equal", []string{"GOMAXPROCS=4"}, []string{"GOMAXPROCS=4"}, 0},
		{"TZ equal", []string{"TZ=UTC"}, []string{"TZ=UTC"}, 0},
		{"startup var only in current env", nil, []string{"GOGC=75"}, 0},
		{"LDFLAGS is not an LD_ var", []string{"LDFLAGS=-O2"}, nil, 0},
		{"PATH differs", []string{"PATH=/usr/bin"}, []string{"PATH=/bin"}, 0},
		{"HTTPS_PROXY differs", []string{"HTTPS_PROXY=http://proxy"}, nil, 0},
		{"COI_CONFIG differs", []string{"COI_CONFIG=/x.toml"}, nil, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			names := append(append([]string{}, startupEnvVars...),
				"LD_LIBRARY_PATH", "LD_DEBUG", "MALLOC_ARENA_MAX")
			for _, name := range names {
				t.Setenv(name, "")
				os.Unsetenv(name)
			}
			for _, e := range tc.cur {
				name, value, _ := strings.Cut(e, "=")
				t.Setenv(name, value)
			}
			path, err := writeReexecEnv(tc.saved)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Remove(path) })
			t.Setenv(incusGroupReexecGuard, "1")
			t.Setenv(incusGroupReexecEnv, path)

			execs := 0
			var gotPath string
			var gotArgv, gotEnv []string
			origExec := reexecExec
			reexecExec = func(p string, argv, env []string) error {
				execs++
				gotPath, gotArgv, gotEnv = p, argv, env
				return nil
			}
			t.Cleanup(func() { reexecExec = origExec })

			MaybeReexecUnderIncusGroup()

			if execs != tc.execs {
				t.Fatalf("re-execs: got %d, want %d", execs, tc.execs)
			}
			if tc.execs == 0 {
				return
			}
			if exe, err := os.Executable(); err != nil || gotPath != exe {
				t.Errorf("exec path: got %q, want this executable", gotPath)
			}
			if !reflect.DeepEqual(gotArgv, os.Args) {
				t.Errorf("argv: got %v, want %v", gotArgv, os.Args)
			}
			for _, e := range tc.saved {
				if !slices.Contains(gotEnv, e) {
					t.Errorf("merged env must carry %q:\n%s", e, strings.Join(gotEnv, "\n"))
				}
			}
			if !slices.Contains(gotEnv, incusGroupReexecGuard+"=1") {
				t.Errorf("merged env must carry the guard:\n%s", strings.Join(gotEnv, "\n"))
			}
			for _, e := range gotEnv {
				if strings.HasPrefix(e, incusGroupReexecEnv+"=") {
					t.Errorf("env-file path variable must not survive:\n%s", strings.Join(gotEnv, "\n"))
				}
			}
		})
	}
}

// A failed startup re-exec warns (without printing environment values) and
// still applies the merged environment in-process; the guard stays set.
func TestRestoreReexecEnv_StartupReexecFailureWarns(t *testing.T) {
	path, err := writeReexecEnv([]string{"GOMAXPROCS=3", "COI_T_SECRET=" + execEnvSecret})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(path) })
	t.Setenv(incusGroupReexecGuard, "1")
	t.Setenv(incusGroupReexecEnv, path)
	t.Setenv("GOMAXPROCS", "")
	os.Unsetenv("GOMAXPROCS")
	t.Setenv("COI_T_SECRET", "")

	origExec := reexecExec
	reexecExec = func(_ string, _ []string, _ []string) error {
		return errors.New("exec boom")
	}
	t.Cleanup(func() { reexecExec = origExec })

	stderr := captureStderr(t, MaybeReexecUnderIncusGroup)

	if !strings.Contains(stderr, "Warning:") {
		t.Errorf("no warning on stderr: %q", stderr)
	}
	if strings.Contains(stderr, execEnvSecret) {
		t.Errorf("warning must not print environment values: %q", stderr)
	}
	if got := os.Getenv("GOMAXPROCS"); got != "3" {
		t.Errorf("GOMAXPROCS: got %q, want the saved value applied in-process", got)
	}
	if got := os.Getenv("COI_T_SECRET"); got != execEnvSecret {
		t.Errorf("COI_T_SECRET: got %q, want the saved value applied in-process", got)
	}
	if got := os.Getenv(incusGroupReexecGuard); got != "1" {
		t.Errorf("guard: got %q, want 1", got)
	}
}

// reexecHelperMarker marks the helper process of
// TestRestoreReexecEnv_RealProcess.
const reexecHelperMarker = "COI_T_REEXEC_HELPER"

// TestRestoreReexecEnv_RealProcess runs the restore in a real process
// chain: the helper starts with the guard and an env file, and
// MaybeReexecUnderIncusGroup re-execs it with the real syscall.Exec when a
// startup variable differs. The helper reports what the process sees after
// the restore; the start log counts process starts, so a plain variable
// must not cost the extra process.
func TestRestoreReexecEnv_RealProcess(t *testing.T) {
	cases := []struct {
		name   string
		saved  []string
		starts int
		timing bool
		gomax  string
	}{
		{"timing variable re-execs", []string{"COI_T_PLAIN=x", "COI_TIMING_DEBUG=1"}, 2, true, ""},
		{"runtime variable re-execs", []string{"COI_T_PLAIN=x", "GOMAXPROCS=1"}, 2, false, "1"},
		{"plain variable applies in-process", []string{"COI_T_PLAIN=x"}, 1, false, ""},
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			report := filepath.Join(dir, "report")
			startLog := filepath.Join(dir, "starts")
			envFile, err := writeReexecEnv(tc.saved)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe, "-test.run=^TestRestoreReexecHelperProcess$", "-test.v")
			cmd.Env = []string{
				incusGroupReexecGuard + "=1",
				incusGroupReexecEnv + "=" + envFile,
				reexecHelperMarker + "=1",
				"COI_T_REPORT=" + report,
				"COI_T_START_LOG=" + startLog,
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("helper failed: %v\n%s", err, out)
			}
			starts, err := os.ReadFile(startLog)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(string(starts), "start\n"); got != tc.starts {
				t.Errorf("process starts: got %d, want %d", got, tc.starts)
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
			if tc.gomax != "" && seen["gomaxprocs"] != tc.gomax {
				t.Errorf("GOMAXPROCS: got %q, want %s", seen["gomaxprocs"], tc.gomax)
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
// (marker set): it logs its start, calls MaybeReexecUnderIncusGroup —
// which re-execs this process once when a startup variable differs — and
// reports what the process then sees.
func TestRestoreReexecHelperProcess(t *testing.T) {
	if os.Getenv(reexecHelperMarker) == "" {
		t.Skip("re-exec helper — runs only when started by TestRestoreReexecEnv_RealProcess")
	}
	logPath := os.Getenv("COI_T_START_LOG")
	reportPath := os.Getenv("COI_T_REPORT")
	if logPath == "" || reportPath == "" {
		t.Fatal("COI_T_START_LOG and COI_T_REPORT must be set")
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(f, "start")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	MaybeReexecUnderIncusGroup()

	report := "timing=" + strconv.FormatBool(timing.Enabled()) +
		"\ngomaxprocs=" + strconv.Itoa(runtime.GOMAXPROCS(0)) +
		"\nvalue=" + os.Getenv("COI_T_PLAIN") +
		"\nguard=" + os.Getenv(incusGroupReexecGuard) +
		"\nenvpathvar=" + os.Getenv(incusGroupReexecEnv) + "\n"
	if err := os.WriteFile(reportPath, []byte(report), 0o600); err != nil {
		t.Fatal(err)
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
