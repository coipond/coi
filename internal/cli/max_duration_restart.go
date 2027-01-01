package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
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
// counts from the new start. A session with nothing to resume (nothing was
// sent before the limit) starts a new session on the slot instead, since the
// tool would refuse the resume and leave a bash prompt.
func restartShellSession(s *shellState) error {
	if !waitSupervisorExit(s.result.ContainerName, supervisorExitTimeout) {
		resumeCommand := session.ResumeCommand(s.sessionID, app.profile, app.profileFromDefault, app.profileFromResume)
		return fmt.Errorf("max_duration restart: the supervisor of %s did not exit; start the session again with: %s", s.result.ContainerName, resumeCommand)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("max_duration restart: %w", err)
	}
	if nothingToResume(s) {
		fmt.Fprintf(os.Stderr, "\nmax_duration reached: starting a new session (restart_on_max_duration; session %s has no conversation to resume)\n", s.sessionID)
		return reexec(exe, freshArgs(os.Args, s.slotNum), os.Environ())
	}
	fmt.Fprintf(os.Stderr, "\nmax_duration reached: restarting session %s (restart_on_max_duration)\n", s.sessionID)
	return reexec(exe, restartArgs(os.Args, s.sessionID, s.slotNum), os.Environ())
}

// nothingToResume reports whether the session's saved data shows it holds no
// conversation. Only a tool that can tell (tool.ConversationChecker) and a
// save that exists count: a missing or failed save, or a tool that resumes
// "the latest" with no ID, keeps the resume, so a conversation is never
// dropped. The check looks in the project of the container's own workspace
// path: a conversation saved under another one counts as nothing to resume,
// because coi does not resume another project's conversation.
func nothingToResume(s *shellState) bool {
	checker, ok := s.toolInstance.(tool.ConversationChecker)
	if !ok || s.sessionsDir == "" || s.sessionID == "" || s.toolInstance.ConfigDirName() == "" {
		return false
	}
	stateDir := filepath.Join(s.sessionsDir, s.sessionID, s.toolInstance.ConfigDirName())
	if info, err := os.Stat(stateDir); err != nil || !info.IsDir() {
		return false
	}
	return !checker.HasConversation(stateDir, session.ContainerWorkspace(s.result))
}

// freshArgs is argv with --slot=<slot> added the way restartArgs adds it and
// every resume flag (--resume, --continue, with or without a value) dropped,
// so the new process starts a new session on the same slot.
func freshArgs(argv []string, slot int) []string {
	end := len(argv)
	for i, arg := range argv {
		if i > 0 && arg == "--" {
			end = i
			break
		}
	}
	out := make([]string, 0, len(argv)+1)
	for _, arg := range argv[:end] {
		if arg == "--resume" || arg == "--continue" || strings.HasPrefix(arg, "--resume=") ||
			strings.HasPrefix(arg, "--continue=") || strings.HasPrefix(arg, "--slot=") {
			continue
		}
		out = append(out, arg)
	}
	out = append(out, "--slot="+strconv.Itoa(slot))
	return append(out, argv[end:]...)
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
