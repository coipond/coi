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
	if len(calls) != 1 || !strings.Contains(calls[0], "-- timeout 30s sh -c stop() {") ||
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
		{"no env", nil, "-- timeout 30s sh -c stop() {"},
		{"env", map[string]string{"A": "b"}, `exec "$@" sh timeout 30s sh -c stop() {`},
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

// runExecTimeoutScript runs command under the real timeout words on the test
// host and returns its stdout, stderr, exit code and run time.
func runExecTimeoutScript(t *testing.T, d time.Duration, command ...string) (string, string, int, time.Duration) {
	t.Helper()
	argv := append(timeoutWords(d), command...)
	// A leaked process holds the output open: bound the wait for it.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.WaitDelay = 10 * time.Second
	cmd.Stdin = strings.NewReader("from stdin")
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Errorf("run %q: %v", command, err)
	}
	return stdout.String(), stderr.String(), cmd.ProcessState.ExitCode(), elapsed
}

// The fake incus never runs the guest argv, so only this test executes
// execTimeoutScript.
func TestExecTimeoutScript_Host(t *testing.T) {
	for _, bin := range []string{"timeout", "pgrep"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("no %s on this host", bin)
		}
	}
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no /proc on this host")
	}

	const deadline = time.Second
	tests := []struct {
		name       string
		timeout    time.Duration
		command    string
		wantCode   int
		wantStdout string
		// The run lasts from min to max.
		min, max time.Duration
		// left matches the command's processes, none of which may survive.
		left string
	}{
		{
			name: "early exit keeps status, stdin and the three std fds", timeout: 30 * time.Second,
			command: "cat; ls /proc/self/fd | wc -l; exit 7", wantCode: 7, wantStdout: "from stdin4\n",
			max: 10 * time.Second,
		},
		{
			name: "a command killed by a signal gets no shell job report", timeout: 30 * time.Second,
			command: "kill -TERM $$", wantCode: 143, max: 10 * time.Second,
		},
		{
			name: "obedient command returns at the deadline", timeout: deadline,
			command: "exec sleep 9101", wantCode: 124, min: deadline, max: deadline + 3*time.Second,
			left: "^sleep 9101$",
		},
		{
			name: "child cleaning up on SIGTERM is not cut short", timeout: deadline,
			command:  `(trap "sleep 1; echo cleaned; exit" TERM; sleep 9102 & wait) & exec sleep 9102`,
			wantCode: 124, wantStdout: "cleaned\n", min: deadline + time.Second, max: deadline + 4*time.Second,
			left: "^sleep 9102$",
		},
		{
			name: "a second SIGTERM does not change the grace of an ignoring tree", timeout: deadline,
			command: `trap "" TERM; sleep 9103 & sleep 5; kill -TERM 0; sleep 9103`, wantCode: -1,
			min: deadline + execTimeoutKillGrace, max: deadline + execTimeoutKillGrace + 3*time.Second,
			left: "^sleep 9103$",
		},
		{
			name: "SIGTERM-ignoring child of an obedient command dies after the grace", timeout: deadline,
			command: `(trap "" TERM; exec sleep 9104) & exec sleep 9104`, wantCode: -1,
			min: deadline + execTimeoutKillGrace, max: deadline + execTimeoutKillGrace + 4*time.Second,
			left: "^sleep 9104$",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stdout, stderr, code, elapsed := runExecTimeoutScript(t, tt.timeout, "sh", "-c", tt.command)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if stdout != tt.wantStdout || stderr != "" {
				t.Errorf("stdout = %q, stderr = %q, want %q and no stderr", stdout, stderr, tt.wantStdout)
			}
			if elapsed < tt.min || elapsed > tt.max {
				t.Errorf("the run took %v, want %v to %v", elapsed, tt.min, tt.max)
			}
			if tt.left == "" {
				return
			}
			if pids, _ := exec.Command("pgrep", "-f", tt.left).Output(); len(pids) > 0 {
				t.Errorf("processes survived the timeout: %s", strings.Fields(string(pids)))
				_ = exec.Command("pkill", "-KILL", "-f", tt.left).Run()
			}
		})
	}
}
