package container

import (
	"context"
	"errors"
	"io"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

// execTimeoutKillGrace is how long the in-container timeout(1) gets to
// escalate SIGTERM to SIGKILL (its -k) after the deadline. The local incus
// client must outlive that escalation: killing the client first makes incusd
// SIGKILL only timeout(1) and orphan its child.
const execTimeoutKillGrace = 5 * time.Second

// execClientKillMargin is the extra time the local incus client gets past
// the kill grace before Go kills it (WaitDelay): the window in which the
// in-container KILL lands and the client exits on its own with the
// command's status.
const execClientKillMargin = 5 * time.Second

// execTimeoutContext bounds one exec by its [exec] timeout. Tests replace it
// to expire the limit on a signal from the fake instead of on the wall clock,
// so CPU load cannot move it.
var execTimeoutContext = func(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// timeoutWords returns the in-container timeout(1) argv that bounds a command
// by d: it signals the command's process group at d and SIGKILLs it
// execTimeoutKillGrace later, so the whole tree dies even if the coi client
// is gone.
func timeoutWords(d time.Duration) []string {
	return []string{"timeout", "-k", timeoutSeconds(execTimeoutKillGrace), timeoutSeconds(d)}
}

// timeoutSeconds formats d the way timeout(1) parses an interval: a whole or
// fractional number of seconds ("5s", "0.1s").
func timeoutSeconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + "s"
}

// runExecLimited runs the incus exec argv with in as stdin and stdout and
// stderr as the output writers. When timeout > 0 it bounds the run: on expiry
// the local incus client gets SIGTERM (the in-container timeout(1) word stops
// the command) and is killed only execClientKillMargin after the kill grace,
// so the client lives long enough to report the command's exit. timedOut
// reports that the deadline fired.
func runExecLimited(in io.Reader, stdout, stderr io.Writer, timeout time.Duration, args ...string) (bool, error) {
	cmdArgs := buildIncusCommand(args...)
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = execTimeoutContext(timeout)
		defer cancel()
	}
	cmd := execIncusCommandContext(ctx, cmdArgs)
	cmd.Stdin = in
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	var timedOutFlag atomic.Bool
	if timeout > 0 {
		cmd.Cancel = func() error {
			timedOutFlag.Store(true)
			return cmd.Process.Signal(syscall.SIGTERM)
		}
		cmd.WaitDelay = execTimeoutKillGrace + execClientKillMargin
	}

	err := runIncus(cmd)
	timedOut := timedOutFlag.Load() || errors.Is(err, context.DeadlineExceeded)
	return timedOut, err
}

// headTail is an io.Writer that keeps at most max bytes of a stream: the
// first ceil(max/2) and the last floor(max/2). Total counts every byte
// written, so a caller can tell the kept text was cut. max 0 keeps
// everything.
type headTail struct {
	max   int
	head  []byte
	tail  []byte
	Total int64
}

// Write implements io.Writer: it buffers and never fails.
func (h *headTail) Write(p []byte) (int, error) {
	n := len(p)
	h.Total += int64(n)
	if h.max == 0 {
		h.tail = append(h.tail, p...)
		return n, nil
	}
	headLen := (h.max + 1) / 2
	tailLen := h.max / 2
	if len(h.head) < headLen {
		take := min(len(p), headLen-len(h.head))
		h.head = append(h.head, p[:take]...)
		p = p[take:]
	}
	if tailLen > 0 {
		h.tail = append(h.tail, p...)
		if len(h.tail) > tailLen {
			h.tail = h.tail[len(h.tail)-tailLen:]
		}
	}
	return n, nil
}

// truncated reports whether bytes were cut from the stream.
func (h *headTail) truncated() bool {
	return h.max > 0 && h.Total > int64(h.max)
}

// String returns the kept bytes: head and tail with an omission marker
// between them once the stream was cut.
func (h *headTail) String() string {
	if !h.truncated() {
		return string(h.head) + string(h.tail)
	}
	omitted := h.Total - int64(h.max)
	return string(h.head) + "\n[... " + strconv.FormatInt(omitted, 10) + " bytes omitted ...]\n" + string(h.tail)
}

// ExecCapture is the captured output of a container command. The totals
// count every byte the command wrote, even when [exec] max_output cut the
// kept text shorter.
type ExecCapture struct {
	Stdout      string
	Stderr      string
	StdoutTotal int64
	StderrTotal int64
}
