package container

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// execEnvSecret holds bytes a naive quoting would break on.
const execEnvSecret = "s3cr'et \"$HOME\" `id`\nline2 \\x"

// fakeRunningIncus is fakeIncusScript whose `incus exec` runs the command
// after "--" on the host, with the exec's stdin, so a test sees the env the
// command gets. It returns the call log.
func fakeRunningIncus(t *testing.T) string {
	t.Helper()
	return fakeIncusScript(t, `case " $* " in *" exec "*)
  while [ "$1" != "--" ]; do shift; done
  shift
  exec "$@"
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

func TestStageExecEnv_StagesAsExecUser(t *testing.T) {
	logPath := fakeRunningIncus(t)
	uid, gid := 1234, 1235
	words, err := StageExecEnv(context.Background(), "c1", &uid, &gid, map[string]string{"SECRET": execEnvSecret})
	if err != nil {
		t.Fatalf("StageExecEnv: %v", err)
	}
	calls := incusCalls(t, logPath)
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "exec c1 --user 1234 --group 1235 -- sh -c ") {
		t.Fatalf("calls = %q, want one stage exec as 1234:1235", calls)
	}
	path := words[len(words)-1]
	t.Cleanup(func() { _ = os.Remove(path) })
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("staged file: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("staged file mode = %o, want 600", mode)
	}
	assertNoSecretOnArgv(t, logPath, execEnvSecret)
}

func TestStageExecEnv_FilesWithoutEnv(t *testing.T) {
	fakeRunningIncus(t)
	path := filepath.Join(t.TempDir(), "f")
	if _, err := StageExecEnv(context.Background(), "c1", nil, nil, nil, StagedFile{Path: path, Content: "x"}); err != nil {
		t.Fatalf("StageExecEnv: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "x" {
		t.Errorf("file = %q (err %v), want %q", got, err, "x")
	}
}

func TestStageExecEnv_NoPathIsError(t *testing.T) {
	fakeIncusScript(t, "exit 0")
	if _, err := StageExecEnv(context.Background(), "c1", nil, nil, map[string]string{"A": "b"}); err == nil ||
		!strings.Contains(err.Error(), "no file path returned") {
		t.Errorf("err = %v, want no file path error", err)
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

func TestStageExecEnv_WritesFilesInSameExec(t *testing.T) {
	logPath := fakeRunningIncus(t)
	dir := t.TempDir()
	files := []StagedFile{
		{Path: filepath.Join(dir, "a.prompt"), Content: "12\nline two\n" + execEnvSecret},
		{Path: filepath.Join(dir, "empty"), Content: ""},
	}
	words, err := StageExecEnv(context.Background(), "c1", nil, nil, map[string]string{"SECRET": execEnvSecret}, files...)
	if err != nil {
		t.Fatalf("StageExecEnv: %v", err)
	}
	if calls := incusCalls(t, logPath); len(calls) != 1 {
		t.Fatalf("calls = %q, want one exec", calls)
	}
	for _, f := range files {
		got, err := os.ReadFile(f.Path)
		if err != nil || string(got) != f.Content {
			t.Errorf("%s = %q (err %v), want %q", f.Path, got, err, f.Content)
		}
		if info, err := os.Stat(f.Path); err == nil && info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", f.Path, info.Mode().Perm())
		}
	}
	out, err := exec.Command(words[0], append(words[1:], "printenv", "SECRET")...).Output()
	if err != nil || string(out) != execEnvSecret+"\n" {
		t.Errorf("staged env SECRET = %q (err %v), want %q", out, err, execEnvSecret)
	}
	assertNoSecretOnArgv(t, logPath, execEnvSecret)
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
