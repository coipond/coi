package cli

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
)

// noClientIdle is the idle time of a tmux session no client is attached to
// (or that does not exist): nobody can be typing into it.
const noClientIdle = time.Duration(math.MaxInt64)

// tmuxIdleWatcher reads user input activity from the tool's tmux session in
// the container, for [limits.runtime] stop_idle_wait.
type tmuxIdleWatcher struct {
	containerName string
	exec          func(command string, uid *int) (string, error)
	resolveUID    func() (*int, error)
	uid           *int
}

func newTmuxIdleWatcher(containerName string) *tmuxIdleWatcher {
	mgr := container.NewManager(containerName)
	return &tmuxIdleWatcher{
		containerName: containerName,
		exec: func(command string, uid *int) (string, error) {
			return mgr.ExecCommand(command, container.ExecCommandOptions{User: uid, Capture: true})
		},
		resolveUID: func() (*int, error) { return tmuxExecUser(mgr) },
	}
}

// user is the code user tmux runs as: tmux keeps one socket per uid.
func (w *tmuxIdleWatcher) user() (*int, error) {
	if w.uid == nil {
		uid, err := w.resolveUID()
		if err != nil {
			return nil, err
		}
		w.uid = uid
	}
	return w.uid, nil
}

// IdleFor is the time since the last key or mouse input of any client
// attached to the tool's tmux session (tmux's client_activity), measured by
// the container's clock.
func (w *tmuxIdleWatcher) IdleFor(ctx context.Context) (time.Duration, error) {
	uid, err := w.user()
	if err != nil {
		return 0, err
	}
	out, err := w.exec(tmuxIdleScript(w.containerName), uid)
	if err != nil {
		return 0, fmt.Errorf("read tmux activity: %w", err)
	}
	return parseTmuxIdle(out)
}

// Notify shows msg in the status line of every client attached to the tool's
// tmux session.
func (w *tmuxIdleWatcher) Notify(ctx context.Context, msg string) {
	uid, err := w.user()
	if err != nil {
		return
	}
	_, _ = w.exec(fmt.Sprintf(
		"tmux list-clients -t %s -F '#{client_name}' 2>/dev/null | while read -r c; do tmux display-message -c \"$c\" -d 15000 %s; done",
		container.ShellQuote(session.TmuxSessionTarget(w.containerName)), container.ShellQuote(msg)), uid)
}

// tmuxIdleScript prints the container's time and the latest client_activity
// of the session's clients, both in Unix seconds; only the time when no
// client is attached or the session does not exist.
func tmuxIdleScript(containerName string) string {
	return fmt.Sprintf(
		"printf '%%s ' \"$(date +%%s)\"; tmux list-clients -t %s -F '#{client_activity}' 2>/dev/null | sort -n | tail -n 1",
		container.ShellQuote(session.TmuxSessionTarget(containerName)))
}

// parseTmuxIdle reads tmuxIdleScript's output.
func parseTmuxIdle(out string) (time.Duration, error) {
	fields := strings.Fields(out)
	if len(fields) == 0 || len(fields) > 2 {
		return 0, fmt.Errorf("unexpected tmux activity output %q", out)
	}
	now, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("unexpected tmux activity output %q", out)
	}
	if len(fields) == 1 {
		return noClientIdle, nil
	}
	last, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("unexpected tmux activity output %q", out)
	}
	if last >= now {
		return 0, nil
	}
	return time.Duration(now-last) * time.Second, nil
}
