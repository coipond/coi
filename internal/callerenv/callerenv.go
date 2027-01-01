// Package callerenv rebuilds the caller's environment in the coi that the
// incus-admin sudo re-exec starts. internal/container re-executes coi
// through sudo, whose env_reset would strip the caller's variables; the
// parent names a 0600 file holding them on the argv, and this package's
// init reads it and applies the values.
//
// It is an init so that the variables other package inits read
// (COI_TIMING_DEBUG in timing, COI_NFT_DEBUG in nftmonitor,
// DEBUG_HTTP2_GOROUTINES in net/http) take effect without another process
// start. Go initializes packages in import-path order, each after its own
// imports, so callerenv precedes those three only because its path sorts
// first and it imports nothing but the standard library: a rename or a new
// import can break that. Packages that sort even earlier, such as
// github.com/BurntSushi/toml, run before the restore; a variable they read
// belongs in startupEnvVars, which forces one final re-exec.
package callerenv

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const (
	// ReexecGuard names the variable that marks an already re-executed
	// coi — the loop backstop so a re-exec can never recurse.
	ReexecGuard = "COI_INCUS_GROUP_REEXEC"
	// ReexecEnvFile names the variable that carries the path of the 0600
	// file the re-exec parent writes the caller's environment into. Only
	// the path goes on the sudo argv; the values stay in the file, which
	// the re-executed coi reads once and deletes, and which the parent
	// removes when sudo fails before the child starts.
	ReexecEnvFile = "COI_INCUS_GROUP_REEXEC_ENV"
)

// reexecExec replaces the current process with argv (via execve). On
// success it does not return. Overridable in tests.
var reexecExec = syscall.Exec

// init restores the caller's environment in the re-executed child; only
// the re-exec parent sets the guard.
func init() {
	if os.Getenv(ReexecGuard) != "" {
		restoreReexecEnv()
	}
}

// readReexecEnv reads the file the parent wrote. The path arrives on
// argv, where another user could race to replace it, so anything that is not
// a regular file with no group or world access, owned by the current user,
// is refused. The file is unlinked before it is read, so no later process
// can open it again while this fd stays valid.
func readReexecEnv(path string) ([]string, error) {
	//nolint:gosec // G703: our own re-exec file; the checks below guard it
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to read environment file: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("failed to read environment file: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("refusing environment file %s: not a private regular file", path)
	}
	uid := uint32(os.Getuid()) //nolint:gosec // G115: a uid always fits in uint32
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != uid {
		f.Close()
		return nil, fmt.Errorf("refusing environment file %s: not owned by the current user", path)
	}
	//nolint:gosec // G703: same file, verified private and owned just above
	if err := os.Remove(path); err != nil {
		f.Close()
		return nil, fmt.Errorf("failed to remove environment file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("failed to read environment file: %w", err)
	}
	var env []string
	for _, e := range strings.Split(string(data), "\x00") {
		if e != "" {
			env = append(env, e)
		}
	}
	return env, nil
}

// mergeReexecEnv applies saved on top of current with env(1) semantics: a
// saved NAME=value replaces the current entry of that name in place, a new
// name is appended, and the guard is set last so the result always carries
// it. The env-file path variable is dropped: the file is gone, and a nested
// coi must not try to read it again.
func mergeReexecEnv(current, saved []string) []string {
	merged := make([]string, 0, len(current)+len(saved)+1)
	index := make(map[string]int, len(current)+len(saved))
	add := func(e string) {
		name, _, _ := strings.Cut(e, "=")
		if name == ReexecEnvFile || name == ReexecGuard {
			return
		}
		if i, ok := index[name]; ok {
			merged[i] = e
			return
		}
		index[name] = len(merged)
		merged = append(merged, e)
	}
	for _, e := range current {
		add(e)
	}
	for _, e := range saved {
		add(e)
	}
	return append(merged, ReexecGuard+"=1")
}

// restoreReexecEnv rebuilds the caller's environment in the re-executed
// coi: it reads and deletes the env file the parent named on argv
// (ReexecEnvFile) and applies the merged environment in-process. A
// variable consumed before this init (needsStartupReexec) cannot be applied
// that way: one difference forces one final re-exec of this image with the
// merged environment; a failed exec only warns and the in-process apply
// still runs. Best-effort: on any problem the session continues, at worst
// with sudo's environment.
func restoreReexecEnv() {
	path := os.Getenv(ReexecEnvFile)
	if path == "" {
		return
	}
	saved, err := readReexecEnv(path)
	if err != nil {
		os.Unsetenv(ReexecEnvFile)
		fmt.Fprintf(os.Stderr, "Warning: continuing without the caller's environment: %v\n", err)
		return
	}
	merged := mergeReexecEnv(os.Environ(), saved)
	if needsStartupReexec(merged) {
		var execErr error
		if exe, exeErr := os.Executable(); exeErr == nil {
			execErr = reexecExec(exe, os.Args, merged)
		} else {
			execErr = exeErr
		}
		if execErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: continuing without the caller's startup environment: %v\n", execErr)
		}
	}
	applyReexecEnv(merged)
}

// startupEnvVars lists the variables consumed before this package's init,
// so that only a fresh process start can apply them. The Go runtime reads
// GOMAXPROCS, GOGC, GOMEMLIMIT, GOTRACEBACK and GODEBUG at exec; os.Setenv
// re-parses GODEBUG but updates only the runtime-changeable settings, not
// the startup ones (gctrace, madvdontneed, ...). glibc reads
// GLIBC_TUNABLES and the families in startupEnvPrefixes (release builds
// are cgo). TZ is fixed by the init of BurntSushi/toml, which runs earlier
// and loads time.Local; it also keeps the offset in its own variables, so
// replacing time.Local here would not be enough.
var startupEnvVars = []string{
	"GOMAXPROCS", "GOGC", "GOMEMLIMIT", "GOTRACEBACK", "GODEBUG",
	"GLIBC_TUNABLES", "TZ",
}

// startupEnvPrefixes lists the prefixes of startup variable families read
// by name pattern: the dynamic loader's LD_* and glibc malloc's MALLOC_*.
var startupEnvPrefixes = []string{"LD_", "MALLOC_"}

// isStartupEnvVar reports whether name is consumed before this package's
// init, so only a fresh process start can apply a change to it.
func isStartupEnvVar(name string) bool {
	for _, n := range startupEnvVars {
		if name == n {
			return true
		}
	}
	for _, p := range startupEnvPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// needsStartupReexec reports whether merged differs from the current
// environment in a startup variable. An unset current value differs from
// any saved one, an empty one included. merged only adds to or overrides
// the current environment, so a variable sudo itself set carries its
// current value here and never triggers.
func needsStartupReexec(merged []string) bool {
	for _, e := range merged {
		name, value, ok := strings.Cut(e, "=")
		if !ok || !isStartupEnvVar(name) {
			continue
		}
		if cur, set := os.LookupEnv(name); !set || cur != value {
			return true
		}
	}
	return false
}

// applyReexecEnv sets the merged environment in this process: os.Setenv
// reaches every os.Getenv consumer, PATH lookups and child processes
// included. The env-file path variable is dropped.
func applyReexecEnv(merged []string) {
	for _, e := range merged {
		if name, value, ok := strings.Cut(e, "="); ok {
			os.Setenv(name, value)
		}
	}
	os.Unsetenv(ReexecEnvFile)
}
