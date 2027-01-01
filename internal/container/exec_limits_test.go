package container

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	if len(calls) != 1 || !strings.Contains(calls[0], "-- timeout 30s sh -c left() {") ||
		!strings.Contains(calls[0], "sleep 5s") ||
		!strings.HasSuffix(calls[0], "exit $? sh 30 sh -c x") {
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

// The incus client outlives the deadline long enough for the command's own
// cleanup, whose output is kept.
func TestExecArgsCaptureResult_KeepsOutputAfterTimeout(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DIR", dir)
	fakeIncusScript(t, `trap 'sleep 2; echo cleaned; exit 143' TERM; : > "$DIR/ready"; while :; do sleep 0.05; done`)
	fireExecTimeoutOnReady(t, dir)

	capture, err := NewManager("c1").ExecArgsCaptureResult([]string{"sh", "-c", "x"}, ExecCommandOptions{Timeout: 30 * time.Second})
	if !errors.Is(err, ErrExecTimedOut) {
		t.Fatalf("err = %v, want ErrExecTimedOut", err)
	}
	if capture.Stdout != "cleaned\n" {
		t.Errorf("Stdout = %q, want the output written 2s after SIGTERM", capture.Stdout)
	}
}

// The limit argument is whole seconds for shell arithmetic, rounded up so the
// wrapper never stops a command before timeout(1) does.
func TestTimeoutWords_FractionalLimit(t *testing.T) {
	words := timeoutWords(1500 * time.Millisecond)
	if got := words[1] + " " + words[len(words)-1]; got != "1.5s 2" {
		t.Errorf("timeout and wrapper limit = %q, want 1.5s 2", got)
	}
}

func TestExecArgsStreamed_Timeout(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"no env", nil, "-- timeout 30s sh -c left() {"},
		{"env", map[string]string{"A": "b"}, `exec "$@" sh timeout 30s sh -c left() {`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("DIR", dir)
			log := fakeIncusScript(t, execTimeoutFake)
			termPath := fireExecTimeoutOnReady(t, dir)

			_, err := NewManager("c1").ExecArgsStreamed([]string{"sh", "-c", "x"}, ExecCommandOptions{Timeout: 30 * time.Second, Env: tt.env})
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
				!strings.HasSuffix(calls[0], "exit $? sh 30 sh -c x") {
				t.Errorf("incus calls = %q, want %q", calls, tt.want)
			}
		})
	}
}

// Under a timeout a command that ends in time keeps its own exit status and
// still has its stderr watched and shown.
func TestExecArgsStreamed_EarlyExitWithTimeout(t *testing.T) {
	for _, tt := range []struct {
		body string
		want bool
	}{
		{"echo out; exit 3", false},
		{"echo out; echo err >&2; exit 3", true},
	} {
		fakeIncusScript(t, tt.body)
		var saw bool
		var err error
		out := captureStderr(t, func() {
			saw, err = NewManager("c1").ExecArgsStreamed([]string{"x"}, ExecCommandOptions{Timeout: 30 * time.Second})
		})
		if err == nil || err.Error() != "exit status 3" {
			t.Errorf("%q: err = %v, want the bare exit status 3", tt.body, err)
		}
		if saw != tt.want {
			t.Errorf("%q: saw stderr = %v, want %v", tt.body, saw, tt.want)
		}
		if !strings.Contains(out, "out\n") || strings.Contains(out, "err\n") != tt.want {
			t.Errorf("%q: streamed output = %q", tt.body, out)
		}
	}
}

// requireExecTimeoutTools skips a test that runs execTimeoutScript on a host
// without the guest tools it calls.
func requireExecTimeoutTools(t *testing.T) {
	t.Helper()
	for _, bin := range []string{"timeout", "pgrep"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("no %s on this host", bin)
		}
	}
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no /proc on this host")
	}
}

// runExecTimeoutScript runs command under the real timeout words on the test
// host and returns its stdout, stderr, exit code and run time. A sig other
// than 0 goes to timeout(1), as the incus client forwards it, once the command
// has created the file $READY.
//
// incus exec hands a command only its three std fds, but a child here also
// inherits what the test process was started with, such as the fds a CI runner
// leaves open: those are marked close-on-exec first.
func runExecTimeoutScript(t *testing.T, d time.Duration, sig syscall.Signal, command ...string) (string, string, int, time.Duration) {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range fds {
		if fd, _ := strconv.Atoi(e.Name()); fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
	argv := append(timeoutWords(d), command...)
	// A leaked process holds the output open: bound the wait for it.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.WaitDelay = 10 * time.Second
	cmd.Stdin = strings.NewReader("from stdin")
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	ready := filepath.Join(t.TempDir(), "ready")
	cmd.Env = append(os.Environ(), "READY="+ready)
	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if sig != 0 {
		for _, err := os.Stat(ready); err != nil; _, err = os.Stat(ready) {
			if ctx.Err() != nil {
				t.Fatal("the command never got ready")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
	}
	err = cmd.Wait()
	elapsed := time.Since(start)
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Errorf("run %q: %v", command, err)
	}
	return stdout.String(), stderr.String(), cmd.ProcessState.ExitCode(), elapsed
}

// wantNoProcess fails when a process whose command line matches pattern is
// left on the host, and kills it.
func wantNoProcess(t *testing.T, pattern string) {
	t.Helper()
	if pids, _ := exec.Command("pgrep", "-f", pattern).Output(); len(pids) > 0 {
		t.Errorf("processes survived: %s", strings.Fields(string(pids)))
		_ = exec.Command("pkill", "-KILL", "-f", pattern).Run()
	}
}

// The fake incus never runs the guest argv, so only the _Host tests execute
// execTimeoutScript.
func TestExecTimeoutScript_Host(t *testing.T) {
	requireExecTimeoutTools(t)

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
			stdout, stderr, code, elapsed := runExecTimeoutScript(t, tt.timeout, 0, "sh", "-c", tt.command)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if stdout != tt.wantStdout || stderr != "" {
				t.Errorf("stdout = %q, stderr = %q, want %q and no stderr", stdout, stderr, tt.wantStdout)
			}
			if elapsed < tt.min || elapsed > tt.max {
				t.Errorf("the run took %v, want %v to %v", elapsed, tt.min, tt.max)
			}
			if tt.left != "" {
				wantNoProcess(t, tt.left)
			}
		})
	}
}

// A signal the incus client forwards, such as a Ctrl-C, reaches the command
// as it does without a limit, and one that does not end the command does not
// lift the limit.
func TestExecTimeoutScript_ForwardedSignalHost(t *testing.T) {
	requireExecTimeoutTools(t)

	signals := []struct {
		name string
		sig  syscall.Signal
	}{
		{"HUP", syscall.SIGHUP},
		{"INT", syscall.SIGINT},
		{"QUIT", syscall.SIGQUIT},
		{"USR1", syscall.SIGUSR1},
		{"USR2", syscall.SIGUSR2},
	}
	version, _ := exec.Command("timeout", "--version").Output()
	for i, tt := range signals {
		// GNU timeout, unlike the uutils one in the coi image, dies from these
		// instead of forwarding them.
		if strings.Contains(string(version), "GNU") && (tt.sig == syscall.SIGUSR1 || tt.sig == syscall.SIGUSR2) {
			continue
		}
		t.Run(tt.name+" ends the command", func(t *testing.T) {
			t.Parallel()
			sleep := "sleep " + strconv.Itoa(9201+i)
			_, stderr, code, elapsed := runExecTimeoutScript(t, 30*time.Second, tt.sig,
				"sh", "-c", `: >"$READY"; exec `+sleep)
			if want := 128 + int(tt.sig); code != want || stderr != "" {
				t.Errorf("exit code = %d, stderr = %q, want %d and no stderr", code, stderr, want)
			}
			if elapsed > 10*time.Second {
				t.Errorf("the run took %v, want it to end at the signal", elapsed)
			}
			wantNoProcess(t, "^"+sleep+"$")
		})
		t.Run(tt.name+" handled by the command keeps the limit", func(t *testing.T) {
			t.Parallel()
			sleep := "sleep " + strconv.Itoa(9211+i)
			stdout, _, _, elapsed := runExecTimeoutScript(t, 2*time.Second, tt.sig, "sh", "-c",
				`trap "echo handled" `+tt.name+`; trap "echo stopped; exit" TERM; `+
					`(trap "" `+tt.name+`; exec `+sleep+`) & : >"$READY"; while :; do sleep 0.1; done`)
			if stdout != "handled\nstopped\n" {
				t.Errorf("stdout = %q, want one handled signal and one SIGTERM", stdout)
			}
			if elapsed < 2*time.Second || elapsed > 6*time.Second {
				t.Errorf("the run took %v, want the 2s limit", elapsed)
			}
			wantNoProcess(t, "^"+sleep+"$")
		})
	}

	t.Run("no signal is ignored at the start", func(t *testing.T) {
		t.Parallel()
		stdout, _, _, _ := runExecTimeoutScript(t, 30*time.Second, 0, "grep", "SigIgn", "/proc/self/status")
		_, mask, _ := strings.Cut(strings.TrimSpace(stdout), "\t")
		ignored, err := strconv.ParseUint(mask, 16, 64)
		if err != nil {
			t.Fatalf("SigIgn line %q: %v", stdout, err)
		}
		for _, tt := range signals {
			if ignored&(1<<(tt.sig-1)) != 0 {
				t.Errorf("the command starts with SIG%s ignored", tt.name)
			}
		}
	})
}

// A command that survives a Ctrl-C may run for hours more: the wrapper's wait
// for it must not keep polling at the first rate.
func TestExecTimeoutScript_SurvivedSignalBacksOffHost(t *testing.T) {
	requireExecTimeoutTools(t)
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep on this host")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	fake := "#!/bin/sh\necho \"$1\" >>'" + log + "'\nexec " + sleep + " \"$1\"\n"
	if err := os.WriteFile(filepath.Join(dir, "sleep"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, _, code, _ := runExecTimeoutScript(t, 30*time.Second, syscall.SIGINT,
		"sh", "-c", `trap "" INT; : >"$READY";  `+sleep+` 6; exit 5`)
	// uutils timeout reports the signal it forwarded, GNU timeout the
	// command's own status.
	if code != 5 && code != 128+int(syscall.SIGINT) {
		t.Errorf("exit code = %d, want the command's 5 or the signal's 130", code)
	}
	out, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	pauses := map[string]int{}
	for _, p := range strings.Fields(string(out)) {
		pauses[p]++
	}
	if pauses["0.1"] != 20 || pauses["1"] == 0 {
		t.Errorf("pauses = %v, want 20 of 0.1s, then 1s ones", pauses)
	}
}
