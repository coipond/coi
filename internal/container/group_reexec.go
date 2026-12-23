package container

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// incusGroupReexecGuard, when set in the environment, means we have already
// re-executed under the incus-admin group — the loop backstop so a re-exec can
// never recurse.
const incusGroupReexecGuard = "COI_INCUS_GROUP_REEXEC"

// incusGroupReexecEnv names the variable that carries the path of the 0600
// file the re-exec parent writes the caller's environment into. Only the path
// goes on the sudo argv; the values stay in the file, which the re-executed
// coi reads once and deletes.
const incusGroupReexecEnv = "COI_INCUS_GROUP_REEXEC_ENV"

// reexecProbe / reexecExec are indirections so tests can exercise the decision
// logic without actually shelling out to sudo or replacing the process.
var (
	// reexecProbe reports whether `sudo -n -u <user> env true` succeeds — i.e.
	// the sudo re-exec would be seamless (passwordless). It probes via `env`,
	// the same command the real re-exec runs, so a command-restricted sudoers
	// policy can't let the probe pass while the real exec is denied. Overridable
	// in tests.
	reexecProbe = func(sudoPath, username string) bool {
		return exec.Command(sudoPath, "-n", "-u", username, "env", "true").Run() == nil
	}
	// reexecExec replaces the current process with argv (via execve). On success
	// it does not return. Overridable in tests.
	reexecExec = func(path string, argv []string, env []string) error {
		return syscall.Exec(path, argv, env)
	}
)

// MaybeReexecUnderIncusGroup re-executes coi as the current user through sudo
// when the user belongs to the incus-admin group in /etc/group but the current
// login session has not activated it yet — the window right after
// `usermod -aG incus-admin` (e.g. immediately after install.sh), before the
// user has logged out and back in.
//
// sudo runs initgroups(3) for the target user, so the re-executed coi inherits
// the user's full, current supplementary group list — including the freshly
// added incus-admin — and can reach the Incus socket. This removes the
// "log out and back in" step without reintroducing sg/newgrp (deliberately
// dropped in #360 because they are root-restricted on some distros); sudo is
// the portable privileged path.
//
// It is strictly best-effort and never makes things worse: it returns (letting
// the caller proceed to the normal, clear-error path) whenever a seamless
// re-exec is unnecessary or impossible —
//   - already re-executed (guard set), or not Linux,
//   - incus / sudo not installed, or the incus-admin group is absent,
//   - the group is already active in this session,
//   - the user is not actually a member in /etc/group,
//   - Incus is already reachable (the inactive group isn't actually blocking),
//   - passwordless `sudo -u` is not available (so it would prompt/hang).
//
// On a successful re-exec the process image is replaced and this never returns.
func MaybeReexecUnderIncusGroup() {
	if os.Getenv(incusGroupReexecGuard) != "" {
		restoreReexecEnv()
		return
	}
	if runtime.GOOS != "linux" {
		return
	}
	if _, err := exec.LookPath("incus"); err != nil {
		return
	}

	grp, err := user.LookupGroup("incus-admin")
	if err != nil {
		return
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		return
	}

	// Already active in this session? Nothing to do.
	if active, err := os.Getgroups(); err == nil {
		for _, g := range active {
			if g == gid {
				return
			}
		}
	}

	// Must be a member in /etc/group — otherwise sudo could not grant it and a
	// re-exec would be pointless (and this is not the state we handle).
	cur, err := user.Current()
	if err != nil || !UserInGroupFile(cur.Username, "incus-admin") {
		return
	}

	// If Incus is already reachable, there is nothing to fix — do NOT re-exec.
	// The group being inactive only matters when it actually blocks socket
	// access; when the socket is reachable another way (e.g. a 0666 socket, or
	// access granted out of band) a re-exec would be pointless and could perturb
	// the environment (sudo resets it) for a command that already works. This
	// keeps the re-exec strictly to the genuine "can't reach the daemon because
	// the group isn't active yet" case.
	if Available() {
		return
	}

	sudoPath, err := exec.LookPath("sudo")
	if err != nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}

	// Only hijack the process if passwordless sudo -u actually works; otherwise
	// fall through so the caller can print the clear re-login guidance instead
	// of surfacing a raw sudo password prompt or error.
	if !reexecProbe(sudoPath, cur.Username) {
		return
	}

	// The environment must reach the re-exec'd coi without values on the sudo
	// argv: sudo stays alive for the whole session and any local user can read
	// its command line. sudo's env_reset would otherwise strip HTTPS_PROXY,
	// COI_* config vars, the user's PATH, etc. — silently changing
	// build/config behavior. Re-running as the SAME user is not a privilege
	// escalation, so forwarding the full environment is safe here.
	reexecUnderIncusGroup(sudoPath, cur.Username, exe, os.Environ(), os.Args[1:])
}

// reexecUnderIncusGroup replaces this process with the sudo re-exec, handing
// environ to the new process image through a 0600 file so no value lands on
// any argv. It returns only when the re-exec could not happen: the file
// could not be written (a warning names the cause), or the exec failed; the
// caller then proceeds with its own environment.
func reexecUnderIncusGroup(sudoPath, username, exe string, environ, args []string) {
	envFile, err := writeReexecEnv(environ)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not re-run coi with the incus-admin group: %v\n", err)
		return
	}
	argv := buildReexecArgv(sudoPath, username, exe, envFile, args)
	// If exec fails for any reason, just return and let normal flow continue.
	_ = reexecExec(sudoPath, argv, environ)
	os.Remove(envFile)
}

// reexecEnvFallbackDir is the fallback directory for the env file when the
// temp dir is not writable. Overridable in tests.
var reexecEnvFallbackDir = "/tmp"

// writeReexecEnv writes environ to a new file and returns its path. The
// file is 0600 and created with O_EXCL, so no other process can observe or
// replace it before the re-executed coi deletes it. It goes to the temp
// dir, falling back to reexecEnvFallbackDir when that is not writable, so
// a broken TMPDIR does not lose the re-exec.
func writeReexecEnv(environ []string) (string, error) {
	dir := os.TempDir()
	path, err := writeReexecEnvIn(dir, environ)
	if err == nil || dir == reexecEnvFallbackDir {
		return path, err
	}
	path2, err2 := writeReexecEnvIn(reexecEnvFallbackDir, environ)
	if err2 != nil {
		return "", errors.Join(err, err2)
	}
	return path2, nil
}

// writeReexecEnvIn creates the env file in dir and returns its path. Each
// entry is followed by a NUL byte; env entries never contain NUL.
func writeReexecEnvIn(dir string, environ []string) (string, error) {
	f, err := os.CreateTemp(dir, "coi-reexec-env-*")
	if err != nil {
		return "", fmt.Errorf("failed to create environment file: %w", err)
	}
	for _, e := range environ {
		if _, err := f.WriteString(e + "\x00"); err != nil {
			f.Close()
			os.Remove(f.Name())
			return "", fmt.Errorf("failed to write environment file: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("failed to write environment file: %w", err)
	}
	return f.Name(), nil
}

// readReexecEnv reads the file writeReexecEnv wrote. The path arrives on
// argv, where another user could race to replace it, so anything that is not a
// regular file with no group or world access, owned by the current user, is
// refused. The file is unlinked before it is read, so no later process can
// open it again while this fd stays valid.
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
		if name == incusGroupReexecEnv || name == incusGroupReexecGuard {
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
	return append(merged, incusGroupReexecGuard+"=1")
}

// restoreReexecEnv rebuilds the caller's environment in the re-executed
// coi: it reads and deletes the env file the parent named on argv
// (incusGroupReexecEnv) and applies the merged environment in-process. A
// variable consumed before the pre-run (needsStartupReexec) cannot be
// applied that way: one difference forces one final re-exec of this image
// with the merged environment; a failed exec only warns and the
// in-process apply still runs. Best-effort: on any problem the session
// continues, at worst with sudo's environment.
func restoreReexecEnv() {
	path := os.Getenv(incusGroupReexecEnv)
	if path == "" {
		return
	}
	saved, err := readReexecEnv(path)
	if err != nil {
		os.Unsetenv(incusGroupReexecEnv)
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

// startupEnvVars lists the variables consumed before the pre-run, where
// os.Setenv cannot change their effect; a difference forces the final
// re-exec. Grouped by who reads them:
//   - the Go runtime at process start: GOMAXPROCS, GOGC, GOMEMLIMIT,
//     GOTRACEBACK; GODEBUG too — os.Setenv re-parses it but updates only
//     the runtime-changeable settings, not the startup ones (gctrace,
//     madvdontneed, ...);
//   - net/http into a package variable at init: DEBUG_HTTP2_GOROUTINES;
//   - coi's own package inits: COI_TIMING_DEBUG and COI_TIMING_DEBUG_JSON
//     (timing), COI_NFT_DEBUG (nftmonitor);
//   - glibc at process start: GLIBC_TUNABLES, and TZ — time.Local loads
//     the zone on first use and nothing can tell whether it already has,
//     so any TZ difference re-execs;
//   - the dynamic loader and glibc malloc, by prefix: release builds are
//     cgo, so LD_* and MALLOC_* are read at exec (startupEnvPrefixes).
var startupEnvVars = []string{
	"GOMAXPROCS", "GOGC", "GOMEMLIMIT", "GOTRACEBACK", "GODEBUG",
	"DEBUG_HTTP2_GOROUTINES",
	"COI_TIMING_DEBUG", "COI_TIMING_DEBUG_JSON", "COI_NFT_DEBUG",
	"GLIBC_TUNABLES", "TZ",
}

// startupEnvPrefixes lists the prefixes of startup variable families read
// by name pattern: the dynamic loader's LD_* and glibc malloc's MALLOC_*.
var startupEnvPrefixes = []string{"LD_", "MALLOC_"}

// isStartupEnvVar reports whether name is consumed before the pre-run, so
// only a fresh process start can apply a change to it.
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
// any saved one (TZ unset selects the system zone, TZ= selects UTC).
// merged only adds to or overrides the current environment, so a variable
// sudo itself set carries its current value here and never triggers.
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
	os.Unsetenv(incusGroupReexecEnv)
}

// buildReexecArgv assembles the sudo command line that re-runs coi under the
// user's full group set:
//
//		sudo -n -u <user> env <guard>=1 <env-path-var>=<file> <exe> <args...>
//
//	  - -n              never prompt (callers probe passwordless sudo first)
//	  - -u <user>       run as the SAME user -> initgroups activates incus-admin
//	  - <guard>=1       survives env_reset and stops any re-exec recursion
//	  - <env-path-var>  names the 0600 file carrying the caller's environment,
//	    which sudo's env_reset would otherwise strip (proxy vars, COI_* config,
//	    PATH, ...); only the path is on argv, never a value
//
// Kept pure so the exact form is unit-tested without shelling out.
func buildReexecArgv(sudoPath, username, exe, envFile string, args []string) []string {
	argv := []string{
		sudoPath, "-n", "-u", username, "env",
		incusGroupReexecGuard + "=1", incusGroupReexecEnv + "=" + envFile, exe,
	}
	return append(argv, args...)
}
