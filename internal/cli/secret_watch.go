package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/session"
)

// secretMaskState is what the watch over a container's secret_paths masks
// needs (session.SecretMaskWatcher).
type secretMaskState struct {
	// Since is when the container was about to start with its masks set.
	Since time.Time `json:"since"`
	// Terminal is the terminal that started the session ("" for none). A
	// supervisor has none of its own.
	Terminal string `json:"terminal"`
}

// secretMaskState returns the state for watching the container's secret
// masks, or nil when it has none, and records it for the supervisors of an
// earlier start (secretMasksChanged). A zero since is for a container that
// this command did not start: its recorded start still counts, and it keeps
// its masks whatever this command's config says.
func (a *App) secretMaskState(containerName string, since time.Time) *secretMaskState {
	recorded, _ := recordedSecretMasks(containerName)
	// Without secret_paths a start sets no masks: do not ask Incus then.
	noMasks := len(a.cfg.Security.SecretPaths) == 0 && recorded == nil && !since.IsZero()
	if noMasks || !container.HasSecretMasks(containerName) {
		if recorded != nil {
			recordSecretMasks(containerName, nil)
		}
		return nil
	}
	if since.IsZero() && recorded != nil {
		since = recorded.Since
	}
	state := &secretMaskState{Since: since, Terminal: stderrTerminal()}
	recordSecretMasks(containerName, state)
	return state
}

// secretMaskRecordPath returns the file that holds the masks of the
// container's latest start.
func secretMaskRecordPath(containerName string) (string, error) {
	statePath, _, err := supervisorPaths(containerName)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(statePath, ".json") + "-masks.json", nil
}

// recordSecretMasks writes masks (nil for none) as those of the container's
// latest start.
func recordSecretMasks(containerName string, masks *secretMaskState) {
	path, err := secretMaskRecordPath(containerName)
	if err == nil {
		err = writeSupervisorState(path, supervisorState{ContainerName: containerName, SecretMasks: masks, MasksOnly: true})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not record the secret_paths masks: %v\n", err)
	}
}

// recordedSecretMasks returns the masks of the container's latest start. ok
// is false without a record, or while one is being written.
func recordedSecretMasks(containerName string) (masks *secretMaskState, ok bool) {
	path, err := secretMaskRecordPath(containerName)
	if err != nil {
		return nil, false
	}
	recorded, err := readSupervisorState(path)
	return recorded.SecretMasks, err == nil
}

// secretMasksChanged reports whether the container was started again since
// current was recorded, and returns the masks of that start. A stop and start
// can be over between two polls, so a supervisor may not see the stop. The
// container's start time does not tell: it also changes when the guest
// reboots, and then no other supervisor takes over.
func secretMasksChanged(containerName string, current *secretMaskState) (masks *secretMaskState, changed bool) {
	masks, ok := recordedSecretMasks(containerName)
	if !ok {
		return nil, false
	}
	if masks == nil || current == nil {
		return masks, masks != current
	}
	return masks, !masks.Since.Equal(current.Since)
}

// stderrTerminal returns the path of the terminal behind stderr, or "".
func stderrTerminal() string {
	path, err := os.Readlink("/proc/self/fd/2")
	if err != nil || !isTerminalPath(path) {
		return ""
	}
	return path
}

// isTerminalPath reports whether path names a terminal device.
func isTerminalPath(path string) bool {
	return strings.HasPrefix(path, "/dev/pts/") || strings.HasPrefix(path, "/dev/tty")
}

// startSecretMaskSupervisor starts a supervisor that only watches the secret
// masks of a container started without a session. It does not take the
// supervisor lock, so a session's own supervisor can still start. It takes
// over from the one of an earlier start (secretMasksChanged).
func startSecretMaskSupervisor(a *App, containerName string, since time.Time) error {
	if !container.HasSecretMasks(containerName) {
		return nil
	}
	path, err := secretMaskRecordPath(containerName)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	log := logger.New(containerName, home)
	defer log.Close()
	return launchSupervisor(path, supervisorState{
		ContainerName: containerName,
		Incus:         a.cfg.Incus,
		SecretMasks:   &secretMaskState{Since: since, Terminal: stderrTerminal()},
		MasksOnly:     true,
	}, log)
}

// startSecretMaskWatch starts the watch over the container's secret masks and
// returns its stop. Every message goes to logf. An attached user also sees a
// success in the tmux status line, which leaves the tool's screen alone, and
// a failure on the terminal: the container is frozen then, so tmux cannot
// show it and no tool draws over it.
func startSecretMaskWatch(ctx context.Context, containerName string, state secretMaskState, logf func(string)) (stop func()) {
	w := &session.SecretMaskWatcher{
		ContainerName: containerName,
		Since:         state.Since,
		Warn:          logf,
		OnRehidden: func(paths []string) {
			msg := secretsRehiddenMessage(paths)
			logf(msg)
			newTmuxIdleWatcher(containerName).Notify(ctx, msg)
		},
		OnFailed: func(err error, frozen bool) {
			msg := secretsExposedMessage(containerName, err, frozen)
			logf(msg)
			writeTerminal(state.Terminal, fmt.Sprintf("\r\n\r\n*** SECURITY: %s ***\r\n\r\n", msg))
		},
		OnStopForced: func() {
			msg := fmt.Sprintf("Forced the stop of container %s: it came while a secret_paths mask was being set again, and Incus cannot resume a container that is stopping.", containerName)
			logf(msg)
			writeTerminal(state.Terminal, "\r\n"+msg+"\r\n")
		},
	}
	return w.Start(ctx)
}

// secretsRehiddenMessage tells the user that masks were set again.
func secretsRehiddenMessage(paths []string) string {
	return fmt.Sprintf("Replaced on the host and hidden again: %s. The container may have read the new content for a moment.", strings.Join(paths, ", "))
}

// secretsExposedMessage tells the user that a mask could not be set again.
func secretsExposedMessage(containerName string, err error, frozen bool) string {
	if errors.Is(err, session.ErrStopPending) {
		return fmt.Sprintf("Container %s hangs: it got a stop while a secret_paths mask was being set again (%v). End it with: coi container stop --force %s", containerName, err, containerName)
	}
	if !frozen {
		return fmt.Sprintf("A secret_paths mask could not be set again after a change on the host (%v), and container %s could not be frozen: it can read the file. Stop it with: coi shutdown %s", err, containerName, containerName)
	}
	return fmt.Sprintf("Container %s is FROZEN: a secret_paths mask could not be set again after a change on the host (%v). To set it and resume: coi unfreeze %s", containerName, err, containerName)
}

// writeTerminal writes msg to the terminal at path, if it still exists.
func writeTerminal(path, msg string) {
	if !isTerminalPath(path) {
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(msg)
}
