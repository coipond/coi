package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
)

const toolMissingHint = "add it to [container.build] agents, run coi build --force"

// runGuarded runs a guarded launch command the way incus exec does (bash -c)
// in dir, which holds a file named "c" so an unescaped [container.build]
// would glob to it. It returns stdout, stderr and the exit code.
func runGuarded(t *testing.T, dir, script string) (string, string, int) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "c"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.String(), stderr.String(), exitErr.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return stdout.String(), stderr.String(), 0
}

func TestGuardToolInstalled_Missing(t *testing.T) {
	dir := t.TempDir()
	stdout, stderr, code := runGuarded(t, dir, guardToolInstalled("codex", "coi-no-such-agent --flag"))
	if code != 127 {
		t.Errorf("exit code = %d, want 127", code)
	}
	if !strings.Contains(stderr, "coi: coi-no-such-agent not found in this container") || !strings.Contains(stderr, "If codex is missing") || !strings.Contains(stderr, toolMissingHint) {
		t.Errorf("stderr = %q, want coi's hint", stderr)
	}
	if stdout != "" || strings.Contains(stderr, "command not found") {
		t.Errorf("stdout = %q, stderr = %q, want only coi's hint on stderr", stdout, stderr)
	}
}

// With the tool present the command runs as before, keeping its args and
// exit status.
func TestGuardToolInstalled_Present(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent"), []byte("#!/bin/sh\necho \"ran $*\"\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, _, code := runGuarded(t, dir, guardToolInstalled("claude", "agent --verbose x"))
	if code != 3 || strings.TrimSpace(out) != "ran --verbose x" {
		t.Errorf("got %q (exit %d), want the tool's output and exit 3", out, code)
	}
}

// The check runs at launch, after the pre-launch steps: a binary they
// install passes.
func TestGuardToolInstalled_InstalledByPreLaunch(t *testing.T) {
	dir := t.TempDir()
	install := "printf '#!/bin/sh\\necho ran\\n' > agent && chmod +x agent; "
	out, _, code := runGuarded(t, dir, install+guardToolInstalled("claude", "agent"))
	if code != 0 || strings.TrimSpace(out) != "ran" {
		t.Errorf("got %q (exit %d), want the tool installed by pre-launch to run", out, code)
	}
}

// An absolute [tool] binary that is not executable counts as missing.
func TestGuardToolInstalled_AbsoluteNotExecutable(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "agent")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runGuarded(t, dir, guardToolInstalled("claude", bin+" --verbose"))
	if code != 127 || !strings.Contains(stderr, "coi: "+bin+" not found") {
		t.Errorf("got %q (exit %d), want coi's hint and exit 127", stderr, code)
	}
}

// coi run --prompt runs the same guard: a missing tool exits 127 with the
// hint on stderr, a present one gets its prompt argv.
func TestBuildPromptRunScript_Guarded(t *testing.T) {
	dir := t.TempDir()
	promptPath := filepath.Join(dir, "p.prompt")
	if err := os.WriteFile(promptPath, []byte("do it"), 0o644); err != nil {
		t.Fatal(err)
	}
	claude := func(binary string) tool.Tool {
		cfg := &config.Config{}
		cfg.Tool.Name = "claude"
		cfg.Tool.Binary = binary
		tl, err := getConfiguredTool(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return tl
	}

	script, err := buildPromptRunScript(claude("coi-no-such-agent"), "sid", promptPath)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runGuarded(t, dir, script)
	if code != 127 || stdout != "" || !strings.Contains(stderr, toolMissingHint) {
		t.Errorf("missing tool: stdout=%q stderr=%q exit=%d, want the hint on stderr and exit 127", stdout, stderr, code)
	}

	if err := os.WriteFile(filepath.Join(dir, "agent"), []byte("#!/bin/sh\necho \"ran $* $(cat)\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// the missing-tool fire removed the staged file; stage it again for this fire
	if err := os.WriteFile(promptPath, []byte("do it"), 0o644); err != nil {
		t.Fatal(err)
	}
	script, err = buildPromptRunScript(claude("agent"), "sid", promptPath)
	if err != nil {
		t.Fatal(err)
	}
	stdout, _, code = runGuarded(t, dir, script)
	if code != 0 || !strings.HasPrefix(stdout, "ran ") || !strings.Contains(stdout, "do it") {
		t.Errorf("present tool: stdout=%q exit=%d, want the agent run with the prompt", stdout, code)
	}
}

// A declared tool's coi run --prompt script runs it with headless_args and
// the prompt file as [prompt] declares; prompt text with shell syntax stays
// in the file.
func TestBuildPromptRunScript_DeclaredTool(t *testing.T) {
	dir := t.TempDir()
	promptPath := filepath.Join(dir, "p.prompt")
	const prompt = "--x $(touch pwned) `id`; ' \" | done\n"
	if err := os.WriteFile(promptPath, []byte(prompt), 0o644); err != nil {
		t.Fatal(err)
	}
	agent := "#!/bin/sh\nprintf '%s\\n' \"$@\" > args\ncat > stdin\n"
	if err := os.WriteFile(filepath.Join(dir, "agent"), []byte(agent), 0o755); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		promptDef string
		wantArgs  string
		wantStdin string
	}{
		{"stdin", "stdin = true", "--exit\n", prompt},
		{"file arg", `args = ["--file={prompt_file}"]`, "--exit\n--file=" + promptPath + "\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeToolDefinition(t, "ag", "binary = \"agent\"\n[prompt]\n"+tt.promptDef+"\nheadless_args = [\"--exit\"]\n")
			tl, err := tool.Get("ag")
			if err != nil {
				t.Fatal(err)
			}
			script, err := buildPromptRunScript(tl, "sid", promptPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, stderr, code := runGuarded(t, dir, script); code != 0 {
				t.Fatalf("script %q: exit %d, stderr %q", script, code, stderr)
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Fatal("the prompt text ran as shell code")
			}
			args, _ := os.ReadFile(filepath.Join(dir, "args"))
			stdin, _ := os.ReadFile(filepath.Join(dir, "stdin"))
			if string(args) != tt.wantArgs || string(stdin) != tt.wantStdin {
				t.Errorf("args=%q stdin=%q, want args=%q stdin=%q", args, stdin, tt.wantArgs, tt.wantStdin)
			}
		})
	}
}

// A tool that cannot take the prompt in argv is a usage error (exit 2).
func TestBuildPromptRunScript_OutOfBandRejected(t *testing.T) {
	_, err := buildPromptRunScript(tool.NewPi(), "sid", "/tmp/p.prompt")
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) || exitErr.Code != 2 || !strings.Contains(exitErr.Message, "cannot run a prompt headlessly") {
		t.Errorf("err = %v, want an exit 2 usage error", err)
	}
}

// Against a real tmux: the hint survives the tmux wrapper's quoting, both
// for a new session and for a command sent into an existing one.
func TestGuardToolInstalled_Tmux(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "c"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "TMUX_TMPDIR="+dir, "TMUX=")
	run := func(args ...string) {
		t.Helper()
		c := exec.Command(args[0], args[1:]...)
		c.Env = env
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	t.Cleanup(func() {
		c := exec.Command("tmux", "kill-server")
		c.Env = env
		_ = c.Run()
	})

	guarded := guardToolInstalled("codex", "coi-no-such-agent")
	prep := exec.Command("bash", "-c", buildTmuxPrepScript(session.TmuxSessionName("c1"), nil))
	prep.Env = env
	prep.Stdin = strings.NewReader(buildTmuxPrepInput(buildTmuxNewSessionCmd(session.TmuxSessionName("c1"), dir, guarded, nil), nil, ""))
	if out, err := prep.CombinedOutput(); err != nil {
		t.Fatalf("prep: %v: %s", err, out)
	}
	waitForHints := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			c := exec.Command("tmux", "capture-pane", "-p", "-J", "-t", session.TmuxPaneTarget("c1"))
			c.Env = env
			out, _ := c.Output()
			if strings.Count(string(out), toolMissingHint) >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("pane shows %d hint(s), want %d:\n%s", strings.Count(string(out), toolMissingHint), n, out)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	waitForHints(1)
	run(tmuxSendKeysArgs("c1", guarded)...)
	waitForHints(2)
}

// A declared tool is never in [container.build] agents, so its hint names the
// steps that can install it instead.
func TestGuardToolInstalled_MissingDeclaredTool(t *testing.T) {
	dir := t.TempDir()
	_, stderr, code := runGuarded(t, dir, guardToolInstalled("aider", "coi-no-such-agent"))
	if code != 127 {
		t.Errorf("exit code = %d, want 127", code)
	}
	want := "aider is a declared tool, and coi build does not install it: " +
		"install its binary with [container.build] script or commands or [tool] pre_launch."
	if !strings.Contains(stderr, want) || strings.Contains(stderr, toolMissingHint) {
		t.Errorf("stderr = %q, want the declared-tool hint only", stderr)
	}
}
