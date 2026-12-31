package callerenv

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// captureStderr returns everything fn wrote to stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = orig }()
	fn()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// writeEnvFile writes the saved entries the way the re-exec parent does
// (NUL-separated, 0600) and returns the path.
func writeEnvFile(t *testing.T, entries ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(path, []byte(strings.Join(entries, "\x00")+"\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The re-executed image (guard set, env file named) reads the file, deletes
// it, and applies the saved values over its own environment in-process:
// saved values win, sudo-only entries (SUDO_USER) survive, the guard stays
// set and the path variable is dropped. No second exec happens unless a
// startup variable differs.
func TestRestoreReexecEnv_RoundTrip(t *testing.T) {
	t.Setenv(ReexecGuard, "1")
	t.Setenv("COI_T_KEEP", "caller")
	t.Setenv("COI_T_WIN", "sudo")
	t.Setenv("COI_T_PLAIN", "sudo")
	t.Setenv("SUDO_USER", "root")

	envFile := writeEnvFile(t,
		"COI_T_KEEP=caller", "COI_T_WIN=caller", "COI_T_PLAIN=caller", "COI_T_NEW=new")
	t.Setenv(ReexecEnvFile, envFile)
	t.Cleanup(func() { os.Unsetenv("COI_T_NEW") })

	execed := false
	origExec := reexecExec
	reexecExec = func(_ string, _ []string, _ []string) error { execed = true; return nil }
	t.Cleanup(func() { reexecExec = origExec })

	restoreReexecEnv()

	if execed {
		t.Error("no startup variable differs: must not re-exec")
	}
	for _, tc := range []struct{ name, want string }{
		{"COI_T_KEEP", "caller"},
		{"COI_T_WIN", "caller"},
		{"COI_T_NEW", "new"},
		{"SUDO_USER", "root"},
		{ReexecGuard, "1"},
	} {
		if got := os.Getenv(tc.name); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	if os.Getenv(ReexecEnvFile) != "" {
		t.Error("env-file path variable must be dropped after restore")
	}
	if _, err := os.Stat(envFile); !os.IsNotExist(err) {
		t.Errorf("env file not deleted: %v", err)
	}
}

// A difference in a variable consumed before this package's init (by the
// runtime, glibc or an earlier package init) forces one final re-exec with
// the merged environment; any other difference is applied in-process.
func TestRestoreReexecEnv_StartupVarReexecs(t *testing.T) {
	cases := []struct {
		name    string
		current map[string]string
		saved   []string
		reexec  bool
	}{
		{
			name:   "runtime variable set by caller re-execs",
			saved:  []string{"GOMAXPROCS=1"},
			reexec: true,
		},
		{
			name:    "runtime variable changed re-execs",
			current: map[string]string{"GOGC": "50"},
			saved:   []string{"GOGC=100"},
			reexec:  true,
		},
		{
			name:   "unset vs empty differs",
			saved:  []string{"GOMEMLIMIT="},
			reexec: true,
		},
		{
			name:    "variable sudo itself set does not trigger",
			current: map[string]string{"GOMAXPROCS": "8"},
			saved:   []string{"GOMAXPROCS=8"},
			reexec:  false,
		},
		{
			name:   "traceback variable re-execs",
			saved:  []string{"GOTRACEBACK=all"},
			reexec: true,
		},
		{
			name:   "godebug variable re-execs",
			saved:  []string{"GODEBUG=gctrace=0"},
			reexec: true,
		},
		{
			name:   "glibc tunables re-exec",
			saved:  []string{"GLIBC_TUNABLES=glibc.malloc.trim_threshold=1"},
			reexec: true,
		},
		{
			name:   "loader variable re-execs",
			saved:  []string{"LD_PRELOAD=/lib/x.so"},
			reexec: true,
		},
		{
			name:   "malloc variable re-execs",
			saved:  []string{"MALLOC_ARENA_MAX=1"},
			reexec: true,
		},
		{
			name:   "timing variable applies in-process",
			saved:  []string{"COI_TIMING_DEBUG=1"},
			reexec: false,
		},
		{
			name:   "nft monitor variable applies in-process",
			saved:  []string{"COI_NFT_DEBUG=1"},
			reexec: false,
		},
		{
			name:   "http2 debug variable applies in-process",
			saved:  []string{"DEBUG_HTTP2_GOROUTINES=1"},
			reexec: false,
		},
		{
			name:    "timezone changed re-execs",
			current: map[string]string{"TZ": "UTC"},
			saved:   []string{"TZ=America/New_York"},
			reexec:  true,
		},
		{
			name:   "plain variable applies in-process",
			saved:  []string{"COI_T_PLAIN=x"},
			reexec: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name, value, _ := strings.Cut(tc.saved[0], "=")
			// t.Setenv registers the restore of the runner's own value;
			// the variable itself must start unset.
			t.Setenv(name, "")
			os.Unsetenv(name)
			for k, v := range tc.current {
				t.Setenv(k, v)
			}
			t.Setenv(ReexecGuard, "1")
			envFile := writeEnvFile(t, tc.saved...)
			t.Setenv(ReexecEnvFile, envFile)

			var execArgv, execEnv []string
			origExec := reexecExec
			reexecExec = func(_ string, argv []string, env []string) error {
				execArgv, execEnv = argv, env
				return nil
			}
			t.Cleanup(func() { reexecExec = origExec })

			restoreReexecEnv()

			if tc.reexec {
				if execEnv == nil {
					t.Fatal("startup variable differs: must re-exec")
				}
				if !slices.Equal(execArgv, os.Args) {
					t.Errorf("re-exec argv: got %q, want %q", execArgv, os.Args)
				}
				joined := strings.Join(execEnv, "\n")
				if !strings.Contains(joined, tc.saved[0]) {
					t.Errorf("re-exec env missing %v: %v", tc.saved[0], execEnv)
				}
				if !strings.Contains(joined, ReexecGuard+"=1") {
					t.Error("re-exec env must carry the guard")
				}
				if strings.Contains(joined, ReexecEnvFile+"=") {
					t.Errorf("re-exec env must not name the env file: %v", execEnv)
				}
				if n := strings.Count(joined, ReexecGuard+"="); n != 1 {
					t.Errorf("re-exec env must carry the guard exactly once, got %d: %v", n, execEnv)
				}
			} else if execEnv != nil {
				t.Errorf("must not re-exec, got env %v", execEnv)
			}
			if got := os.Getenv(name); got != value {
				t.Errorf("%s after restore: got %q, want %q", name, got, value)
			}
		})
	}
}

// When the final re-exec cannot start, the restore warns and still applies
// everything it can in-process.
func TestRestoreReexecEnv_StartupReexecFailureWarns(t *testing.T) {
	t.Setenv(ReexecGuard, "1")
	t.Setenv(ReexecEnvFile, writeEnvFile(t, "GOMAXPROCS=1", "COI_T_PLAIN=x"))
	for _, name := range []string{"GOMAXPROCS", "COI_T_PLAIN"} {
		t.Setenv(name, "")
	}
	origExec := reexecExec
	reexecExec = func(_ string, _ []string, _ []string) error { return errors.New("exec boom") }
	t.Cleanup(func() { reexecExec = origExec })

	w := captureStderr(t, restoreReexecEnv)
	if !strings.Contains(w, "startup environment") || !strings.Contains(w, "exec boom") {
		t.Errorf("missing warning, got %q", w)
	}
	for name, want := range map[string]string{"GOMAXPROCS": "1", "COI_T_PLAIN": "x"} {
		if got := os.Getenv(name); got != want {
			t.Errorf("%s after the failed re-exec: got %q, want %q", name, got, want)
		}
	}
}

// A group-readable env file is refused: the values could be read by another
// user.
func TestRestoreReexecEnv_RejectsGroupReadableFile(t *testing.T) {
	path := writeEnvFile(t, "COI_T_SYMLINK=x")
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ReexecGuard, "1")
	t.Setenv(ReexecEnvFile, path)

	w := captureStderr(t, restoreReexecEnv)
	if !strings.Contains(w, "continuing without the caller's environment") {
		t.Errorf("missing warning, got %q", w)
	}
	if os.Getenv(ReexecEnvFile) != "" {
		t.Error("path variable must be cleared even on failure")
	}
	if os.Getenv("COI_T_SYMLINK") != "" {
		t.Error("group-readable file must not be applied")
	}
}

// A directory at the env-file path is refused before the unlink, which
// would otherwise delete it.
func TestRestoreReexecEnv_RejectsDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "env")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ReexecGuard, "1")
	t.Setenv(ReexecEnvFile, dir)

	w := captureStderr(t, restoreReexecEnv)
	if !strings.Contains(w, "not a private regular file") {
		t.Errorf("missing warning, got %q", w)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("the directory must be left alone: %v", err)
	}
}

// A symlink at the env-file path is refused: the path arrives on argv,
// where another user could race to replace the file with a link.
func TestRestoreReexecEnv_RejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("COI_T_LINKED=x\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ReexecGuard, "1")
	t.Setenv(ReexecEnvFile, link)

	w := captureStderr(t, restoreReexecEnv)
	if !strings.Contains(w, "continuing without the caller's environment") {
		t.Errorf("missing warning, got %q", w)
	}
	if os.Getenv("COI_T_LINKED") != "" {
		t.Error("symlinked file must not be applied")
	}
	if _, err := os.Lstat(link); err != nil {
		t.Errorf("the symlink itself must be left alone: %v", err)
	}
}

// A missing env file is not fatal: the restore warns and the session
// continues with whatever environment sudo gave the process.
func TestRestoreReexecEnv_MissingFile(t *testing.T) {
	t.Setenv(ReexecGuard, "1")
	t.Setenv(ReexecEnvFile, filepath.Join(t.TempDir(), "gone"))

	w := captureStderr(t, restoreReexecEnv)
	if !strings.Contains(w, "continuing without the caller's environment") {
		t.Errorf("missing warning, got %q", w)
	}
	if os.Getenv(ReexecEnvFile) != "" {
		t.Error("path variable must be cleared even on failure")
	}
}

// A guard set without an env-file path (a nested coi inside the
// re-executed one) is silent: there is nothing to restore and nothing to
// warn about.
func TestRestoreReexecEnv_NoPathSilent(t *testing.T) {
	t.Setenv(ReexecGuard, "1")
	os.Unsetenv(ReexecEnvFile)
	w := captureStderr(t, restoreReexecEnv)
	if w != "" {
		t.Errorf("must be silent, got %q", w)
	}
}

// mergeReexecEnv follows env(1) semantics: saved values replace current
// ones in place, new names are appended, the two re-exec variables never
// appear from either side, and the guard is always present.
func TestMergeReexecEnv(t *testing.T) {
	merged := mergeReexecEnv(
		[]string{"PATH=/usr/bin", "TZ=UTC", ReexecEnvFile + "=/tmp/stale", "SUDO_USER=root"},
		[]string{"TZ=Europe/Warsaw", "NEW=1", ReexecGuard + "=0"},
	)
	want := []string{"PATH=/usr/bin", "TZ=Europe/Warsaw", "SUDO_USER=root", "NEW=1", ReexecGuard + "=1"}
	if strings.Join(merged, "\n") != strings.Join(want, "\n") {
		t.Errorf("merged:\n%v\nwant:\n%v", merged, want)
	}
}
