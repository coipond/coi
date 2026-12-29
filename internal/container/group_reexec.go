package container

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"runtime"
	"strconv"
	"syscall"

	"github.com/coipond/coi/internal/callerenv"
)

// reexecProbe / reexecExec are indirections so tests can exercise the
// decision logic without actually shelling out to sudo.
var (
	// reexecProbe reports whether `sudo -n -u <user> env true` succeeds — i.e.
	// the sudo re-exec would be seamless (passwordless). It probes via `env`,
	// the same command the real re-exec runs, so a command-restricted sudoers
	// policy can't let the probe pass while the real exec is denied. Overridable
	// in tests.
	reexecProbe = func(sudoPath, username string) bool {
		return exec.Command(sudoPath, "-n", "-u", username, "env", "true").Run() == nil
	}
	// reexecExec runs argv to completion and returns the error from waiting
	// for it: nil when it exited 0, *exec.ExitError when it ran and failed,
	// any other error when it could not be started at all. While it waits
	// it forwards SIGINT, SIGTERM, SIGHUP and SIGQUIT to argv's process;
	// a SIGHUP or SIGINT the caller ignores stays ignored in the child,
	// but a SIGINT is caught and forwarded even then (see below).
	// Overridable in tests.
	reexecExec = func(path string, argv []string, env []string) error {
		cmd := exec.Command(path, argv[1:]...)
		cmd.Env = env
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		// These signals reached sudo directly while this process was
		// sudo; as a waiter it must pass them on. Catching a signal
		// resets it to default in the child, so leave an ignored one
		// alone: taking it over would strip nohup's protection from
		// the re-executed coi. The Go runtime keeps an inherited
		// ignore only for SIGHUP and SIGINT; an inherited ignore of
		// SIGTERM or SIGQUIT is already gone here.
		sigs := make(chan os.Signal, 1)
		for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
			if !signal.Ignored(sig) {
				signal.Notify(sigs, sig)
			}
		}
		defer signal.Stop(sigs)
		if err := cmd.Start(); err != nil {
			return err
		}
		// A non-interactive shell starts a backgrounded command with
		// SIGINT ignored, and a script that stops coi with kill -INT
		// must still be answered: the waiter catches that SIGINT and
		// forwards it. sudo forwards a SIGINT it receives whatever
		// disposition it inherited, so the signal reaches the command
		// — one that takes SIGINT over stops, one that ignores it
		// does not, exactly as when the group is active and no re-exec
		// happens. Catching it only here, after the child started,
		// keeps the child's inherited ignore: catching it before Start
		// would hand sudo and the command the default disposition and
		// Ctrl+C at the terminal would kill a backgrounded coi.
		signal.Notify(sigs, syscall.SIGINT)
		waited := make(chan error, 1)
		go func() { waited <- cmd.Wait() }()
		for {
			select {
			case sig := <-sigs:
				_ = cmd.Process.Signal(sig)
			case err := <-waited:
				return err
			}
		}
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
// When sudo runs the re-exec, this waits for it and exits with its status;
// it never returns to the command in that case.
func MaybeReexecUnderIncusGroup() {
	if os.Getenv(callerenv.ReexecGuard) != "" {
		// The re-executed child: callerenv's init already restored the
		// caller's environment.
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
	if code, ran := reexecUnderIncusGroup(sudoPath, cur.Username, exe, os.Environ(), os.Args[1:]); ran {
		os.Exit(code)
	}
}

// reexecUnderIncusGroup runs the sudo re-exec, handing environ to the new
// process image through a 0600 file so no value lands on any argv. It
// returns (sudo's exit code, true) when sudo ran: the command already ran
// under the group, so the caller must exit with that code. It returns
// (0, false) — the caller proceeds with its own environment — when the file
// could not be written (a warning names the cause) or sudo could not be
// started at all.
func reexecUnderIncusGroup(sudoPath, username, exe string, environ, args []string) (int, bool) {
	envFile, err := writeReexecEnv(environ)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not re-run coi with the incus-admin group: %v\n", err)
		return 0, false
	}
	argv := buildReexecArgv(sudoPath, username, exe, envFile, args)
	err = reexecExec(sudoPath, argv, environ)
	// The re-executed coi unlinks the file when it starts; when sudo fails
	// first — a policy denial after the probe, a vanished exe, a signal
	// that ended the wait — nothing else removes it.
	os.Remove(envFile)
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, true
	case errors.As(err, &ee):
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			// sudo died from a signal: report it the way a shell would.
			return 128 + int(ws.Signal()), true
		}
		return ee.ExitCode(), true
	default:
		// sudo could not be started: fall through to the normal flow.
		return 0, false
	}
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
		callerenv.ReexecGuard + "=1", callerenv.ReexecEnvFile + "=" + envFile, exe,
	}
	return append(argv, args...)
}
