package cli

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/container"
)

// supervisorExitTimeout bounds the wait for the stopped container's
// supervisor to exit before a restart; it exits once its stop is checked
// (5 s after a graceful stop) and it sees the container stopped.
var supervisorExitTimeout = 30 * time.Second

// reexec replaces this process; a package var so tests can record the call.
var reexec = syscall.Exec

// stoppedForRestart reports whether the attached session ended because
// max_duration stopped its container and [limits.runtime]
// restart_on_max_duration asks for a new start. The timeout monitor records
// the reason before it stops the container, so it is set once the attach
// has ended. An interrupted session (cancelled ctx) fails the read.
func stoppedForRestart(ctx context.Context, s *shellState) bool {
	if background || s.result == nil || s.setupOpts.LimitsConfig == nil ||
		!s.setupOpts.LimitsConfig.Runtime.IsRestartOnMaxDurationEnabled() {
		return false
	}
	reason, err := container.ConfigGetUncached(ctx, s.result.ContainerName, container.StateReasonConfigKey)
	return err == nil && container.StateReason(reason) == container.StateReasonMaxDuration
}

// restartShellSession starts coi again with the same arguments, resuming the
// session on its slot: the persistent container stopped at max_duration is
// started again, an ephemeral one (deleted by the cleanup) is replaced. A
// new process reloads the config and gets a fresh supervisor, so the limit
// counts from the new start.
func restartShellSession(s *shellState) error {
	if !waitSupervisorExit(s.result.ContainerName, supervisorExitTimeout) {
		return fmt.Errorf("max_duration restart: the supervisor of %s did not exit; start the session again with: coi shell --resume=%s", s.result.ContainerName, s.sessionID)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("max_duration restart: %w", err)
	}
	fmt.Fprintf(os.Stderr, "\nmax_duration reached: restarting session %s (restart_on_max_duration)\n", s.sessionID)
	return reexec(exe, restartArgs(os.Args, s.sessionID, s.slotNum), os.Environ())
}

// restartArgs is argv with --resume=<sessionID> and --slot=<slot> added
// after the caller's own flags (the last value of a flag wins) and before a
// "--", which would make them positional. Earlier --resume= and --slot=
// entries are dropped, so argv keeps its size over repeated restarts.
func restartArgs(argv []string, sessionID string, slot int) []string {
	end := len(argv)
	for i, arg := range argv {
		if i > 0 && arg == "--" {
			end = i
			break
		}
	}
	out := make([]string, 0, len(argv)+2)
	for _, arg := range argv[:end] {
		if strings.HasPrefix(arg, "--resume=") || strings.HasPrefix(arg, "--slot=") {
			continue
		}
		out = append(out, arg)
	}
	out = append(out, "--resume="+sessionID, "--slot="+strconv.Itoa(slot))
	return append(out, argv[end:]...)
}
