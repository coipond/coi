package container

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// cappedWriter keeps at most max bytes and, on the first byte over, cancels the
// command: a guest that prints without end is cut off, not buffered.
type cappedWriter struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	max      int
	cancel   context.CancelFunc
	exceeded bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len()+len(p) > w.max {
		w.exceeded = true
		w.cancel()
		return len(p), nil // keep draining; the command is being killed
	}
	return w.buf.Write(p)
}

// IncusOutputBounded runs an incus command whose output comes from an
// untrusted guest (an exec into it): it is killed after timeout, and an output
// over maxBytes is an error, never a hang and never an unbounded buffer. It
// bypasses the config cache (it is for exec, not config reads).
func IncusOutputBounded(timeout time.Duration, maxBytes int, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ctx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	out := &cappedWriter{max: maxBytes, cancel: cancelRun}
	var stderr cappedWriter
	stderr.max, stderr.cancel = 64<<10, cancelRun

	cmd := execIncusCommandContext(ctx, buildIncusCommand(args...))
	cmd.Stdout, cmd.Stderr = out, &stderr
	err := runIncus(cmd)

	out.mu.Lock()
	defer out.mu.Unlock()
	switch {
	case out.exceeded || stderr.exceeded:
		return "", fmt.Errorf("incus %s: output over %d bytes, command stopped", args[0], maxBytes)
	case ctx.Err() == context.DeadlineExceeded:
		return "", fmt.Errorf("incus %s: no answer within %s, command stopped", args[0], timeout)
	case err != nil:
		return strings.TrimSpace(out.buf.String()), toExitError(err, strings.TrimSpace(stderr.buf.String()))
	}
	return strings.TrimSpace(out.buf.String()), nil
}
