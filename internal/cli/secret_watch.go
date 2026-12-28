package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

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
// masks, or nil when it has none.
func (a *App) secretMaskState(containerName string, since time.Time) *secretMaskState {
	if len(a.cfg.Security.SecretPaths) == 0 || !session.HasSecretMasks(containerName) {
		return nil
	}
	return &secretMaskState{Since: since, Terminal: stderrTerminal()}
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
// supervisor lock, so a session's own supervisor can still start.
func startSecretMaskSupervisor(a *App, containerName string, since time.Time) error {
	if !session.HasSecretMasks(containerName) {
		return nil
	}
	statePath, _, err := supervisorPaths(containerName)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	log := logger.New(containerName, home)
	defer log.Close()
	return launchSupervisor(strings.TrimSuffix(statePath, ".json")+"-masks.json", supervisorState{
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
			writeTerminal(state.Terminal, fmt.Sprintf("\r\n\r\n*** [security] %s ***\r\n\r\n", msg))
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
	if !frozen {
		return fmt.Sprintf("A secret_paths file was replaced on the host and could not be hidden again (%v), and container %s could not be frozen: it can read the file. Stop it with: coi shutdown %s", err, containerName, containerName)
	}
	return fmt.Sprintf("Container %s is FROZEN: a secret_paths file was replaced on the host and could not be hidden again (%v). To hide it and resume: coi unfreeze %s", containerName, err, containerName)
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
