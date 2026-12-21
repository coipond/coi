package container

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHeadTail(t *testing.T) {
	tests := []struct {
		name      string
		max       int
		chunks    []string
		want      string
		wantTotal int64
		wantTrunc bool
	}{
		{
			name: "max 0 keeps everything", max: 0,
			chunks: []string{"abc", "def"}, want: "abcdef", wantTotal: 6,
		},
		{
			name: "a stream at the budget is kept whole", max: 26,
			chunks: []string{"abc", "defghijklmnopqrstuvwxyz"}, want: "abcdefghijklmnopqrstuvwxyz", wantTotal: 26,
		},
		{
			name: "head and tail with an omission marker", max: 10,
			chunks: []string{"abc", "d", "efghijklmnopqrstuvwxyz"},
			want:   "abcde\n[... 16 bytes omitted ...]\nvwxyz", wantTotal: 26, wantTrunc: true,
		},
		{
			name: "odd budget splits head over tail", max: 5,
			chunks: []string{"abcdefghijklmnopqrstuvwxyz"},
			want:   "abc\n[... 21 bytes omitted ...]\nyz", wantTotal: 26, wantTrunc: true,
		},
		{
			name: "budget of one keeps the first byte", max: 1,
			chunks: []string{"abcdefghijklmnopqrstuvwxyz"},
			want:   "a\n[... 25 bytes omitted ...]\n", wantTotal: 26, wantTrunc: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &headTail{max: tt.max}
			for _, c := range tt.chunks {
				n, err := h.Write([]byte(c))
				if n != len(c) || err != nil {
					t.Fatalf("Write(%q) = %d, %v", c, n, err)
				}
			}
			if got := h.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
			if h.Total != tt.wantTotal {
				t.Errorf("Total = %d, want %d", h.Total, tt.wantTotal)
			}
			if h.truncated() != tt.wantTrunc {
				t.Errorf("truncated() = %v, want %v", h.truncated(), tt.wantTrunc)
			}
		})
	}
}

func TestExecArgsCaptureResult_MaxOutput(t *testing.T) {
	fakeIncusScript(t, `yes | head -c 100000; yes | head -c 2000 >&2`)

	capture, err := NewManager("c1").ExecArgsCaptureResult([]string{"sh", "-c", "x"}, ExecCommandOptions{MaxOutput: 1000})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if capture.StdoutTotal != 100000 {
		t.Errorf("StdoutTotal = %d, want 100000", capture.StdoutTotal)
	}
	if capture.StderrTotal != 2000 {
		t.Errorf("StderrTotal = %d, want 2000", capture.StderrTotal)
	}
	if !strings.HasPrefix(capture.Stdout, "y\ny\n") || !strings.HasSuffix(capture.Stdout, "y\n") {
		t.Errorf("Stdout does not hold head and tail: %q...", capture.Stdout[:20])
	}
	if !strings.Contains(capture.Stdout, "bytes omitted") {
		t.Errorf("Stdout lacks the omission marker")
	}
	if n := len(capture.Stdout); n < 1000 || n > 1100 {
		t.Errorf("len(Stdout) = %d, want the 1000 kept bytes plus the marker", n)
	}
	if !strings.Contains(capture.Stderr, "bytes omitted") {
		t.Errorf("Stderr lacks the omission marker: %q", capture.Stderr)
	}
	if n := len(capture.Stderr); n < 1000 || n > 1100 {
		t.Errorf("len(Stderr) = %d, want the 1000 kept bytes plus the marker", n)
	}
}

// An attached exec is never timed out: killing it would leave the caller's
// terminal in raw mode, so no timeout(1) word is added.
func TestExecArgs_InteractiveIgnoresTimeout(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")

	if err := NewManager("c1").ExecArgs([]string{"sh", "-c", "x"}, ExecCommandOptions{Interactive: true, Timeout: 30 * time.Second}); err != nil {
		t.Fatalf("ExecArgs() error = %v", err)
	}
	calls := incusCalls(t, log)
	if len(calls) != 1 || !strings.Contains(calls[0], "--force-interactive") {
		t.Fatalf("incus calls = %q, want one interactive exec", calls)
	}
	if strings.Contains(calls[0], "timeout") {
		t.Errorf("an attached exec got a timeout word: %q", calls[0])
	}
}

// timeoutWords fire through the execTimeoutContext seam, not the wall clock:
// the fake signals readiness and the test cancels the context itself.
// fireExecTimeoutOnReady swaps execTimeoutContext for one cancelled once the
// fake has written its ready file, and returns the fake's TERM report path.
func fireExecTimeoutOnReady(t *testing.T, dir string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		ready := filepath.Join(dir, "ready")
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(ready); err == nil {
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	orig := execTimeoutContext
	execTimeoutContext = func(time.Duration) (context.Context, context.CancelFunc) { return ctx, cancel }
	t.Cleanup(func() { execTimeoutContext = orig })
	return filepath.Join(dir, "term")
}

// execTimeoutFake logs its argv, reports readiness, catches TERM and reports
// the signal it got.
const execTimeoutFake = `trap 'echo TERM > "$DIR/term"; exit 143' TERM; : > "$DIR/ready"; while :; do sleep 0.05; done`

func TestExecArgsCaptureResult_Timeout(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DIR", dir)
	log := fakeIncusScript(t, execTimeoutFake)
	termPath := fireExecTimeoutOnReady(t, dir)

	capture, err := NewManager("c1").ExecArgsCaptureResult([]string{"sh", "-c", "x"}, ExecCommandOptions{Timeout: 30 * time.Second})
	if !errors.Is(err, ErrExecTimedOut) {
		t.Fatalf("err = %v, want ErrExecTimedOut", err)
	}
	if want := "command timed out after 30s"; err.Error() != want {
		t.Errorf("err = %q, want %q", err.Error(), want)
	}
	if capture.Stdout != "" || capture.Stderr != "" {
		t.Errorf("capture = %+v, want the empty output the fake wrote", capture)
	}
	term, err := os.ReadFile(termPath)
	if err != nil || strings.TrimSpace(string(term)) != "TERM" {
		t.Errorf("the incus client got %v, want SIGTERM (TERM report: %q)", err, term)
	}
	calls := incusCalls(t, log)
	if len(calls) != 1 || !strings.Contains(calls[0], "-- timeout 30s sh -c exec 3<&0") ||
		!strings.Contains(calls[0], "sleep 5s") ||
		!strings.HasSuffix(calls[0], "exit $? sh sh -c x") {
		t.Errorf("incus calls = %q, want the timeout words before the command", calls)
	}
}

// A command that finishes before the deadline keeps its own status: neither
// the timeout seam nor the limited path may turn a normal exit into
// ErrExecTimedOut, and the error must carry the command's exit code.
func TestExecArgsCaptureResult_EarlyExitWithTimeout(t *testing.T) {
	fakeIncusScript(t, "printf out; printf err >&2; exit 3")

	capture, err := NewManager("c1").ExecArgsCaptureResult([]string{"sh", "-c", "x"}, ExecCommandOptions{Timeout: 30 * time.Second})
	if errors.Is(err, ErrExecTimedOut) {
		t.Fatalf("an early exit reported ErrExecTimedOut: %v", err)
	}
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode != 3 {
		t.Fatalf("err = %v, want an ExitError with code 3", err)
	}
	if capture.Stdout != "out" || capture.Stderr != "err" {
		t.Errorf("capture = %q / %q, want out / err", capture.Stdout, capture.Stderr)
	}
}

func TestExecArgs_Timeout(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"no env", nil, "-- timeout 30s sh -c exec 3<&0"},
		{"env", map[string]string{"A": "b"}, `exec "$@" sh timeout 30s sh -c exec 3<&0`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("DIR", dir)
			log := fakeIncusScript(t, execTimeoutFake)
			termPath := fireExecTimeoutOnReady(t, dir)

			err := NewManager("c1").ExecArgs([]string{"sh", "-c", "x"}, ExecCommandOptions{Timeout: 30 * time.Second, Env: tt.env})
			if !errors.Is(err, ErrExecTimedOut) {
				t.Fatalf("err = %v, want ErrExecTimedOut", err)
			}
			term, err := os.ReadFile(termPath)
			if err != nil || strings.TrimSpace(string(term)) != "TERM" {
				t.Errorf("the incus client got %v, want SIGTERM (TERM report: %q)", err, term)
			}
			calls := incusCalls(t, log)
			if len(calls) != 1 || !strings.Contains(calls[0], tt.want) ||
				!strings.Contains(calls[0], "sleep 5s") ||
				!strings.HasSuffix(calls[0], "exit $? sh sh -c x") {
				t.Errorf("incus calls = %q, want %q", calls, tt.want)
			}
		})
	}
}

// execTimeoutScript runs for real on the test host: timeout(1), setsid,
// /bin/kill and a dash-like sh are the same programs the coi image ships.
// The fake incus never runs the guest argv, so nothing else executes the
// script's escalation or its timer cleanup.
func TestExecTimeoutScript_Host(t *testing.T) {
	for _, bin := range []string{"timeout", "setsid", "/bin/kill", "pgrep"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("no %s on this host", bin)
		}
	}

	t.Run("obedient command returns at the deadline", func(t *testing.T) {
		start := time.Now()
		cmd := exec.Command("timeout", "1s", "sh", "-c", execTimeoutScript, "sh", "sleep", "30")
		out, err := cmd.CombinedOutput()
		elapsed := time.Since(start)

		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 124 {
			t.Fatalf("err = %v, want exit 124", err)
		}
		if elapsed > 3*time.Second {
			t.Errorf("the run took %v, want about the 1s deadline: a timer that "+
				"outlives the wrapper holds the output open", elapsed)
		}
		if strings.Contains(string(out), "Terminated") {
			t.Errorf("the capture carries the shell's job report: %q", out)
		}
		time.Sleep(200 * time.Millisecond)
		left, _ := exec.Command("pgrep", "-f", "coi-exec-timeout-timer").Output()
		if pids := strings.TrimSpace(string(left)); pids != "" {
			t.Errorf("the escalation timer outlived the wrapper: pids %s", pids)
		}
	})

	t.Run("the command inherits only the three std streams", func(t *testing.T) {
		cmd := exec.Command("timeout", "5s", "sh", "-c", execTimeoutScript,
			"sh", "sh", "-c", "ls /proc/self/fd | wc -l")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("err = %v, want the listing to succeed", err)
		}
		// 0, 1, 2 and ls's own directory fd: the parked stdin fd 3 must
		// not reach the command.
		if strings.TrimSpace(string(out)) != "4" {
			t.Errorf("the command sees %q fds, want 4 (the three std streams and ls's own dirfd)",
				strings.TrimSpace(string(out)))
		}
	})

	t.Run("TERM-ignoring tree dies at deadline plus grace", func(t *testing.T) {
		start := time.Now()
		cmd := exec.Command("timeout", "1s", "sh", "-c", execTimeoutScript,
			"sh", "sh", "-c", `trap "" TERM; sleep 91`)
		_, err := cmd.CombinedOutput()
		elapsed := time.Since(start)

		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("err = %v, want a signal exit", err)
		}
		if code := ee.ExitCode(); code != 124 && code != 137 && code != -1 {
			t.Errorf("exit code = %d, want 124, 137, or a signal (the timer kills timeout's group)", code)
		}
		if elapsed < 5500*time.Millisecond || elapsed > 9*time.Second {
			t.Errorf("the run took %v, want the 1s deadline plus the 5s kill grace", elapsed)
		}
		time.Sleep(200 * time.Millisecond)
		left, _ := exec.Command("pgrep", "-f", "sleep 9[1]").Output()
		if pids := strings.TrimSpace(string(left)); pids != "" {
			t.Errorf("the TERM-ignoring tree survived the escalation: pids %s", pids)
		}
	})
}
