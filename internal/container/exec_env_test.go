package container

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// execEnvSecret holds bytes a naive quoting would break on.
const execEnvSecret = "s3cr'et \"$HOME\" `id`\nline2 \\x"

// fakeRunningIncus is fakeIncusScript whose `incus exec` runs the command
// after "--" on the host, with the exec's stdin, and whose `incus file push -`
// writes its stdin to the host path of the destination, so a test sees the
// env the command gets. It returns the call log.
func fakeRunningIncus(t *testing.T) string {
	t.Helper()
	return fakeIncusScript(t, `case " $* " in
*" file push "*)
  for a; do :; done
  cat > "/${a#*/}" ;;
*" exec "*)
  while [ "$1" != "--" ]; do shift; done
  shift
  exec "$@" ;;
esac`)
}

// assertNoSecretOnArgv fails if any logged incus argv holds secret.
func assertNoSecretOnArgv(t *testing.T, logPath, secret string) {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("incus never ran: %v", err)
	}
	for _, part := range strings.Split(secret, "\n") {
		if strings.Contains(string(b), part) {
			t.Errorf("secret %q on the incus argv:\n%s", part, b)
		}
	}
}

// stagedEnvFiles returns the staged env file paths named on the logged argvs.
func stagedEnvFiles(t *testing.T, logPath string) []string {
	t.Helper()
	var paths []string
	for _, c := range incusCalls(t, logPath) {
		if i := strings.Index(c, envFromFileScript+" sh "); i >= 0 {
			paths = append(paths, strings.Fields(c[i+len(envFromFileScript)+4:])[0])
		}
	}
	return paths
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"hello", "'hello'"},
		{"hello world", "'hello world'"},
		{"it's fine", `'it'\''s fine'`},
		{`{"key":"value"}`, `'{"key":"value"}'`},
		{"line1\nline2", "'line1\nline2'"},
		{"", "''"},
	}

	for _, tt := range tests {
		got := ShellQuote(tt.input)
		if got != tt.want {
			t.Errorf("ShellQuote(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}

	// A POSIX shell must parse every quoted word back into exactly the input.
	for _, in := range append([]string{"it's fine", "line1\nline2", ""}, execEnvSecret) {
		out, err := exec.Command("sh", "-c", "printf %s "+ShellQuote(in)).Output()
		if err != nil || string(out) != in {
			t.Errorf("shell round-trip of %q gave %q (%v)", in, out, err)
		}
	}
}

// The rendering must be parseable: a command can carry a multi-line `sh -c`
// script and arguments with spaces and '#'.
func TestShellQuoteArgs(t *testing.T) {
	argv := []string{"sudo", "sh", "-c", "tmp=\"$(mktemp)\"\nprintf '%s\\n' \"$1\" > \"$tmp\"", "sh", "#1000 ALL=(ALL) NOPASSWD: /usr/sbin/nft", "/etc/sudoers.d/coi-nft"}
	got := ShellQuoteArgs(argv)
	if !strings.HasPrefix(got, "sudo sh -c '") || !strings.HasSuffix(got, " /etc/sudoers.d/coi-nft") {
		t.Errorf("unexpected rendering: %s", got)
	}
	// Round-trip: a shell must parse it back into exactly the original argv.
	parsed, err := exec.Command("sh", "-c", "set -- "+got+`; for a in "$@"; do printf '%s\0' "$a"; done`).Output()
	if err != nil {
		t.Fatalf("shell could not parse %q: %v", got, err)
	}
	back := strings.Split(strings.TrimSuffix(string(parsed), "\x00"), "\x00")
	if strings.Join(back, "\x01") != strings.Join(argv, "\x01") {
		t.Errorf("round-trip mismatch:\n got  %q\n want %q", back, argv)
	}
	if ShellQuoteArgs([]string{"sysctl", "-w", "net.ipv4.ip_forward=1"}) != "sysctl -w net.ipv4.ip_forward=1" {
		t.Error("safe arguments should stay unquoted")
	}
	if ShellQuoteArgs([]string{"echo", "=ls"}) != "echo '=ls'" {
		t.Error("a leading '=' must be quoted (zsh =cmd expansion)")
	}
	if ShellQuoteArgs([]string{"echo", ""}) != "echo ''" {
		t.Error("an empty argument must be quoted")
	}
	if ShellQuoteArgs([]string{"echo", "it's"}) != "echo 'it'\\''s'" {
		t.Error(`an embedded quote must be escaped as '\''`)
	}
}

func TestExecCommand_EnvReachesCommandOffArgv(t *testing.T) {
	env := map[string]string{"SECRET": execEnvSecret, "OTHER": "o"}
	for _, tc := range []struct {
		name   string
		stdin  string
		staged bool
	}{
		{name: "capture"},
		{name: "capture with stdin", stdin: "in:", staged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeRunningIncus(t)
			opts := ExecCommandOptions{Capture: true, Env: env}
			if tc.stdin != "" {
				opts.Stdin = strings.NewReader(tc.stdin)
			}
			out, err := NewManager("c1").ExecCommand(`cat; printf '%s|%s' "$SECRET" "$OTHER"`, opts)
			if err != nil {
				t.Fatalf("ExecCommand: %v", err)
			}
			// ExecCommand trims its output; the secret ends in a space-free word.
			if want := tc.stdin + execEnvSecret + "|o"; out != want {
				t.Errorf("output = %q, want %q", out, want)
			}
			assertNoSecretOnArgv(t, logPath, execEnvSecret)
			staged := stagedEnvFiles(t, logPath)
			if tc.staged != (len(staged) == 1) {
				t.Fatalf("staged files = %v, want staged=%v", staged, tc.staged)
			}
			for _, p := range staged {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Errorf("staged env file %s left behind (err %v)", p, err)
				}
			}
		})
	}
}

func TestExecArgs_EnvReachesCommandOffArgv(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interactive bool
	}{
		{name: "plain"},
		{name: "interactive", interactive: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeRunningIncus(t)
			out := filepath.Join(t.TempDir(), "out")
			err := NewManager("c1").ExecArgs(
				[]string{"sh", "-c", `printf %s "$SECRET" > "$1"`, "sh", out},
				ExecCommandOptions{Env: map[string]string{"SECRET": execEnvSecret}, Interactive: tc.interactive},
			)
			if err != nil {
				t.Fatalf("ExecArgs: %v", err)
			}
			if got, _ := os.ReadFile(out); string(got) != execEnvSecret {
				t.Errorf("command saw SECRET=%q, want %q", got, execEnvSecret)
			}
			assertNoSecretOnArgv(t, logPath, execEnvSecret)
			if staged := stagedEnvFiles(t, logPath); tc.interactive != (len(staged) == 1) {
				t.Errorf("staged files = %v, want staged=%v", staged, tc.interactive)
			}
		})
	}
}

func TestExecCommand_NoCaptureEnvReachesCommandOffArgv(t *testing.T) {
	logPath := fakeRunningIncus(t)
	out := filepath.Join(t.TempDir(), "out")
	_, err := NewManager("c1").ExecCommand(`printf %s "$SECRET" > `+ShellQuote(out),
		ExecCommandOptions{Env: map[string]string{"SECRET": execEnvSecret}})
	if err != nil {
		t.Fatalf("ExecCommand: %v", err)
	}
	if got, _ := os.ReadFile(out); string(got) != execEnvSecret {
		t.Errorf("command saw SECRET=%q, want %q", got, execEnvSecret)
	}
	assertNoSecretOnArgv(t, logPath, execEnvSecret)
}

func TestExecArgsCaptureStreams_EnvReachesCommandOffArgv(t *testing.T) {
	logPath := fakeRunningIncus(t)
	out, _, err := NewManager("c1").ExecArgsCaptureStreams(
		[]string{"printenv", "SECRET"},
		ExecCommandOptions{Env: map[string]string{"SECRET": execEnvSecret}},
	)
	if err != nil {
		t.Fatalf("ExecArgsCaptureStreams: %v", err)
	}
	if out != execEnvSecret+"\n" {
		t.Errorf("output = %q, want %q", out, execEnvSecret+"\n")
	}
	assertNoSecretOnArgv(t, logPath, execEnvSecret)
}

// The [exec] limits run the exec through another path than the unlimited one.
func TestExecArgs_LimitedEnvReachesCommandOffArgv(t *testing.T) {
	requireExecTimeoutTools(t)
	for _, tc := range []struct {
		name string
		opts ExecCommandOptions
	}{
		{"timeout", ExecCommandOptions{Timeout: 30 * time.Second}},
		{"max_output", ExecCommandOptions{MaxOutput: 1000}},
	} {
		tc.opts.Env = map[string]string{"SECRET": execEnvSecret}
		t.Run("capture "+tc.name, func(t *testing.T) {
			logPath := fakeRunningIncus(t)
			capture, err := NewManager("c1").ExecArgsCaptureResult([]string{"printenv", "SECRET"}, tc.opts)
			if err != nil || capture.Stdout != execEnvSecret+"\n" {
				t.Errorf("capture = %+v, err = %v, want the command to see %q", capture, err, execEnvSecret)
			}
			assertNoSecretOnArgv(t, logPath, execEnvSecret)
		})
	}
	t.Run("streamed timeout", func(t *testing.T) {
		logPath := fakeRunningIncus(t)
		out := filepath.Join(t.TempDir(), "out")
		_, err := NewManager("c1").ExecArgsStreamed(
			[]string{"sh", "-c", `printf %s "$SECRET" > "$1"`, "sh", out},
			ExecCommandOptions{Env: map[string]string{"SECRET": execEnvSecret}, Timeout: 30 * time.Second},
		)
		if err != nil {
			t.Fatalf("ExecArgsStreamed: %v", err)
		}
		if got, _ := os.ReadFile(out); string(got) != execEnvSecret {
			t.Errorf("command saw SECRET=%q, want %q", got, execEnvSecret)
		}
		assertNoSecretOnArgv(t, logPath, execEnvSecret)
	})
}

func TestExecCommand_NoEnvRunsCommandUnwrapped(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	if _, err := NewManager("c1").ExecCommand("true", ExecCommandOptions{Capture: true}); err != nil {
		t.Fatalf("ExecCommand: %v", err)
	}
	if got, want := incusCalls(t, logPath), []string{"exec c1 -- bash -c true"}; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestExecCommand_InvalidEnvNameFailsBeforeIncus(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	for _, opts := range []ExecCommandOptions{
		{Capture: true},
		{Interactive: true},
	} {
		opts.Env = map[string]string{"BAD-NAME": "v"}
		_, err := NewManager("c1").ExecCommand("true", opts)
		if err == nil || !strings.Contains(err.Error(), `invalid environment variable name "BAD-NAME"`) {
			t.Errorf("err = %v, want invalid name error", err)
		}
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Errorf("incus ran for an invalid env name: %v", incusCalls(t, logPath))
	}
}

func TestStageExecEnv_PushesAsExecUser(t *testing.T) {
	uid, gid := 1234, 1235
	for _, tc := range []struct {
		name        string
		user, group *int
		owner       string
	}{
		{name: "user and group", user: &uid, group: &gid, owner: "--uid 1234 --gid 1235"},
		{name: "user", user: &uid, owner: "--uid 1234 --gid 1234"},
		{name: "root", owner: "--uid 0 --gid 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeRunningIncus(t)
			words, err := StageExecEnv(context.Background(), "c1", tc.user, tc.group, map[string]string{"SECRET": execEnvSecret})
			if err != nil {
				t.Fatalf("StageExecEnv: %v", err)
			}
			path := words[len(words)-1]
			t.Cleanup(func() { _ = os.Remove(path) })
			calls := incusCalls(t, logPath)
			want := "file push " + tc.owner + " --mode 0600 - c1" + path
			if len(calls) != 1 || calls[0] != want || !regexp.MustCompile(`^/tmp/coi-env-[0-9a-f]{32}$`).MatchString(path) {
				t.Fatalf("calls = %q (path %s), want one %q to /tmp/coi-env-<32 hex>", calls, path, want)
			}
			out, err := exec.Command(words[0], append(words[1:], "printenv", "SECRET")...).Output()
			if err != nil || string(out) != execEnvSecret+"\n" {
				t.Errorf("staged env SECRET = %q (err %v), want %q", out, err, execEnvSecret)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("staged env file %s left behind (err %v)", path, err)
			}
			assertNoSecretOnArgv(t, logPath, execEnvSecret)
		})
	}
}

func TestStageExecEnv_PushFailureIsError(t *testing.T) {
	fakeIncusScript(t, "exit 1")
	if _, err := StageExecEnv(context.Background(), "c1", nil, nil, map[string]string{"A": "b"}); err == nil ||
		!strings.Contains(err.Error(), "failed to stage environment in container") {
		t.Errorf("err = %v, want a stage error", err)
	}
}

func TestStageExecEnv_NoEnvRunsNothing(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	words, err := StageExecEnv(context.Background(), "c1", nil, nil, nil)
	if err != nil || words != nil {
		t.Fatalf("StageExecEnv = %q, %v; want nothing", words, err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Errorf("incus ran with no env: %v", incusCalls(t, logPath))
	}
}

func TestIncusArgsLabel_RedactsEnvValues(t *testing.T) {
	got := incusArgsLabel([]string{
		"incus", "--project", IncusProject, "exec", "c1",
		"--env", "TOKEN=hunter2", "--env=KEY=a=b", "--env", "NOVALUE", "--", "echo", "TOKEN=shown",
	})
	want := "exec c1 --env TOKEN=<redacted> --env=KEY=<redacted> --env NOVALUE -- echo TOKEN=shown"
	if got != want {
		t.Errorf("label = %q, want %q", got, want)
	}
}

// An incus exec's stdin may not be reopenable through /proc (CI: "cannot open
// /dev/stdin: Permission denied"); a socket is not either. The env must still
// reach the command, read from fd 0.
func TestExecCommand_EnvFromUnreopenableStdin(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	logPath := fakeIncusScript(t, `while [ "$1" != "--" ]; do shift; done
shift
exec python3 -c 'import socket, subprocess, sys
a, b = socket.socketpair()
a.sendall(sys.stdin.buffer.read())
a.shutdown(socket.SHUT_WR)
sys.exit(subprocess.call(sys.argv[1:], stdin=b))' "$@"`)
	out, err := NewManager("c1").ExecCommand(`printf %s "$SECRET"`,
		ExecCommandOptions{Capture: true, Env: map[string]string{"SECRET": execEnvSecret}})
	if err != nil || out != execEnvSecret {
		t.Errorf("output = %q (err %v), want %q", out, err, execEnvSecret)
	}
	assertNoSecretOnArgv(t, logPath, execEnvSecret)
}

// The env may set any name: f (a name a wrapper might keep the path in) and
// PATH (where rm and cat are found) must not change which file is deleted or
// stop the deletion.
func TestExecArgs_StagedEnvMaySetAnyName(t *testing.T) {
	logPath := fakeRunningIncus(t)
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("victim", []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	err := NewManager("c1").ExecArgs(
		[]string{"/bin/sh", "-c", `printf '%s|%s|%s' "$f" "$PATH" "$SECRET" > "$1"`, "sh", out},
		ExecCommandOptions{Env: map[string]string{"f": "victim", "PATH": "/nonexistent", "SECRET": execEnvSecret}, Interactive: true},
	)
	if err != nil {
		t.Fatalf("ExecArgs: %v", err)
	}
	if got, _ := os.ReadFile(out); string(got) != "victim|/nonexistent|"+execEnvSecret {
		t.Errorf("command env = %q, want f, PATH and SECRET as set", got)
	}
	if _, err := os.Stat("victim"); err != nil {
		t.Errorf("./victim deleted: %v", err)
	}
	for _, p := range stagedEnvFiles(t, logPath) {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("staged env file %s left behind (err %v)", p, err)
		}
	}
}

// A staged env file that cannot be read stops the command: it never runs
// without its env.
func TestEnvFileArgs_UnreadableFileStopsCommand(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	words := EnvFileArgs(filepath.Join(t.TempDir(), "missing"))
	err := exec.Command(words[0], append(words[1:], "touch", marker)...).Run()
	if err == nil {
		t.Error("wrapper exited 0 for a missing env file")
	}
	if _, serr := os.Stat(marker); !os.IsNotExist(serr) {
		t.Errorf("command ran without its env (stat err %v)", serr)
	}
}
