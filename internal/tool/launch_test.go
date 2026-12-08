package tool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCatSubst(t *testing.T) {
	got := catSubst("/home/code/.coi/runs/abc.prompt")
	want := `"$(cat /home/code/.coi/runs/abc.prompt)"`
	if got != want {
		t.Errorf("catSubst = %q, want %q", got, want)
	}
}

func TestClaudeBuildCommandLaunch_PromptAndSystem(t *testing.T) {
	c := NewClaude().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{
		SessionID:        "sid-1",
		PromptFile:       "/run/p",
		SystemPromptFile: "/run/s",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd, " ")
	// Fresh session (no resume) keeps --session-id.
	if !strings.Contains(joined, "--session-id sid-1") {
		t.Errorf("missing --session-id: %q", joined)
	}
	if !strings.Contains(joined, "--append-system-prompt-file /run/s") {
		t.Errorf("missing system prompt: %q", joined)
	}
	if last := cmd[len(cmd)-1]; last != "</run/p" {
		t.Errorf("prompt must be the trailing stdin redirect, got last=%q in %q", last, joined)
	}
}

// Print mode (#701) adds -p so Claude runs to completion and exits, and drops
// --verbose so the fire-and-forget output stays clean. The prompt goes in on
// stdin, not as a positional.
func TestClaudeBuildCommandLaunch_PrintMode(t *testing.T) {
	c := NewClaude().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{
		SessionID:  "sid-1",
		PromptFile: "/run/p",
		Print:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd, " ")
	if !containsArg(cmd, "-p") {
		t.Errorf("print mode must add -p: %q", joined)
	}
	if containsArg(cmd, "--verbose") {
		t.Errorf("print mode must drop --verbose: %q", joined)
	}
	if !strings.Contains(joined, "--permission-mode bypassPermissions") {
		t.Errorf("print mode must keep bypass permissions: %q", joined)
	}
	if last := cmd[len(cmd)-1]; last != stdinPrompt("/run/p") {
		t.Errorf("prompt must go in on stdin, got %q", cmd)
	}
	if strings.Contains(joined, "$(cat /run/p)") {
		t.Errorf("print mode must not pass the prompt as a positional: %q", joined)
	}
}

// runClaudePrintLaunch runs the print-mode launch for prompt through `bash -c`
// as `coi run --prompt` does, with a stub claude on PATH, and returns the
// stub's argv and stdin.
func runClaudePrintLaunch(t *testing.T, prompt string, stdin io.Reader) (argv, gotStdin string) {
	t.Helper()
	argv, gotStdin, err := runLaunch(t, NewClaude().(ToolWithPrompt), LaunchSpec{SessionID: "sid-1", Print: true}, prompt, stdin)
	if err != nil {
		t.Fatal(err)
	}
	return argv, gotStdin
}

// runLaunch stages prompt in a file, runs tl's launch for spec through
// `bash -c` as an orchestrator does, with a stub for the tool binary on PATH,
// and returns the stub's argv (one per line) and stdin.
func runLaunch(t *testing.T, tl ToolWithPrompt, spec LaunchSpec, prompt string, stdin io.Reader) (argv, gotStdin string, err error) {
	t.Helper()
	dir := t.TempDir()
	spec.PromptFile = filepath.Join(dir, "p.prompt")
	if err := os.WriteFile(spec.PromptFile, []byte(prompt), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, err := tl.BuildCommandLaunch(spec)
	if err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + dir + "/argv\ncat > " + dir + "/stdin\n"
	if err := os.WriteFile(filepath.Join(dir, cmd[0]), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	run := exec.CommandContext(ctx, "bash", "-c", strings.Join(cmd, " "))
	run.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	run.Stdin = stdin
	run.WaitDelay = time.Second
	if out, err := run.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("launch failed: %w: %s", err, out)
	}
	rawArgv, err := os.ReadFile(filepath.Join(dir, "argv"))
	if err != nil {
		t.Fatal(err)
	}
	rawStdin, err := os.ReadFile(filepath.Join(dir, "stdin"))
	if err != nil {
		t.Fatal(err)
	}
	return string(rawArgv), string(rawStdin), nil
}

// launchPrompts are prompts a positional argument breaks: "-" starts options,
// and Linux refuses one argv string of 128 KiB or more.
var launchPrompts = map[string]string{
	"version flag": "--version",
	"list item":    "- fix the lint errors",
	"front matter": "---\ntitle: nightly\n---\nUpdate deps\n",
	"over 128 KiB": strings.Repeat("a", 200*1024),
}

// The interactive launch (`coi tool spec`) feeds claude the prompt on stdin,
// byte-exact, with no positional prompt in argv.
func TestClaudeBuildCommandLaunch_PromptOnStdin(t *testing.T) {
	for name, prompt := range launchPrompts {
		t.Run(name, func(t *testing.T) {
			argv, stdin, err := runLaunch(t, NewClaude().(ToolWithPrompt), LaunchSpec{SessionID: "sid-1"}, prompt, nil)
			if err != nil {
				t.Fatal(err)
			}
			if stdin != prompt {
				t.Errorf("stdin = %.40q (%d bytes), want the prompt (%d bytes)", stdin, len(stdin), len(prompt))
			}
			if !strings.HasSuffix(argv, "\n--session-id\nsid-1\n") {
				t.Errorf("argv must end with the session id and carry no prompt, got %.200q", argv)
			}
		})
	}
}

// claude reads the system prompt from its file, so one of 128 KiB or more is
// not refused with "Argument list too long", in either launch mode.
func TestClaudeBuildCommandLaunch_SystemPromptFromFile(t *testing.T) {
	sys := filepath.Join(t.TempDir(), "s.sys")
	if err := os.WriteFile(sys, []byte(strings.Repeat("s", 200*1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, printMode := range []bool{false, true} {
		spec := LaunchSpec{SessionID: "sid-1", SystemPromptFile: sys, Print: printMode}
		argv, stdin, err := runLaunch(t, NewClaude().(ToolWithPrompt), spec, "do it", nil)
		if err != nil {
			t.Fatalf("print=%v: %v", printMode, err)
		}
		if !strings.Contains(argv, "\n--append-system-prompt-file\n"+sys+"\n") {
			t.Errorf("print=%v: argv must name the system prompt file, got %.200q", printMode, argv)
		}
		if stdin != "do it" {
			t.Errorf("print=%v: stdin = %q, want the prompt", printMode, stdin)
		}
	}
}

// codex takes the prompt as the argument after "--", so one starting with "-"
// is not parsed as options.
func TestCodexBuildCommandLaunch_DashPromptAfterSeparator(t *testing.T) {
	for _, spec := range []LaunchSpec{
		{SessionID: "sid-1"},
		{Resume: true, ResumeSessionID: "sess-abc"},
		{Resume: true},
	} {
		for _, prompt := range []string{"--version", "- fix the lint errors", "---\ntitle: nightly\n---\nUpdate deps"} {
			argv, _, err := runLaunch(t, NewCodex().(ToolWithPrompt), spec, prompt, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(argv, "\n--\n"+prompt+"\n") {
				t.Errorf("spec %+v: prompt %q must follow --, got %q", spec, prompt, argv)
			}
		}
	}
}

// A codex prompt up to maxArgLen bytes runs as the argument; one more byte
// fails the exec, so BuildCommandLaunch hands it out-of-band instead.
func TestCodexBuildCommandLaunch_PromptSizeLimit(t *testing.T) {
	c := NewCodex().(ToolWithPrompt)
	prompt := strings.Repeat("a", maxArgLen)
	argv, _, err := runLaunch(t, c, LaunchSpec{SessionID: "sid-1", PromptSize: len(prompt)}, prompt, nil)
	if err != nil {
		t.Fatalf("a %d-byte prompt must run: %v", len(prompt), err)
	}
	if !strings.HasSuffix(argv, "\n"+prompt+"\n") {
		t.Errorf("the prompt must reach codex intact")
	}
	if _, _, err := runLaunch(t, c, LaunchSpec{SessionID: "sid-1"}, prompt+"a", nil); err == nil || !strings.Contains(err.Error(), "Argument list too long") {
		t.Errorf("a %d-byte argument must fail the exec, got %v", maxArgLen+1, err)
	}
	_, err = c.BuildCommandLaunch(LaunchSpec{SessionID: "sid-1", PromptFile: "/run/p", PromptSize: maxArgLen + 1})
	if !errors.Is(err, ErrPromptOutOfBand) {
		t.Errorf("a %d-byte prompt must return ErrPromptOutOfBand, got %v", maxArgLen+1, err)
	}
}

// A print-mode prompt reaches claude byte-exact on stdin: one starting with
// "-" is not parsed as options, and one of 128 KiB or more is not refused
// with "Argument list too long".
func TestClaudeBuildCommandLaunch_PrintModePromptOnStdin(t *testing.T) {
	for name, prompt := range launchPrompts {
		t.Run(name, func(t *testing.T) {
			argv, stdin := runClaudePrintLaunch(t, prompt, nil)
			if stdin != prompt {
				t.Errorf("stdin = %.40q (%d bytes), want the prompt (%d bytes)", stdin, len(stdin), len(prompt))
			}
			if !strings.HasSuffix(argv, "\n-p\n") {
				t.Errorf("argv must end with -p and carry no prompt, got %.200q", argv)
			}
		})
	}
}

// Input piped into the run follows the prompt after a newline, as claude -p
// joins piped stdin with a positional prompt.
func TestClaudeBuildCommandLaunch_PrintModeKeepsPipedStdin(t *testing.T) {
	_, stdin := runClaudePrintLaunch(t, "summarize this", strings.NewReader("piped\ndata\n"))
	if want := "summarize this\npiped\ndata\n"; stdin != want {
		t.Errorf("stdin = %q, want %q", stdin, want)
	}
}

// An open stdin that sends nothing does not block the run: the prompt is
// sent alone after 3s, as claude -p does.
func TestClaudeBuildCommandLaunch_PrintModeSilentStdin(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	defer func() { _ = r.Close() }()
	_, stdin := runClaudePrintLaunch(t, "run alone", r)
	if stdin != "run alone" {
		t.Errorf("stdin = %q, want only the prompt", stdin)
	}
}

// Without print mode, the launch keeps --verbose and adds no -p (interactive
// seeding), so the two paths stay distinct.
func TestClaudeBuildCommandLaunch_NoPrintKeepsVerbose(t *testing.T) {
	c := NewClaude().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{SessionID: "sid-1", PromptFile: "/run/p"})
	if err != nil {
		t.Fatal(err)
	}
	if !containsArg(cmd, "--verbose") {
		t.Errorf("non-print launch should keep --verbose: %q", cmd)
	}
	if containsArg(cmd, "-p") {
		t.Errorf("non-print launch must not add -p: %q", cmd)
	}
}

func containsArg(cmd []string, arg string) bool {
	for _, a := range cmd {
		if a == arg {
			return true
		}
	}
	return false
}

func TestClaudeBuildCommandLaunch_NoPrompt(t *testing.T) {
	c := NewClaude().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{SessionID: "sid-1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(cmd, " "), "cat") {
		t.Errorf("no prompt/system files -> no cat subst, got %q", cmd)
	}
}

func TestClaudeBuildCommandLaunch_Resume(t *testing.T) {
	c := NewClaude().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{
		Resume:          true,
		ResumeSessionID: "prev-9",
		PromptFile:      "/run/p",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd, " ")
	if !strings.Contains(joined, "--resume prev-9") {
		t.Errorf("resume should carry the prior id: %q", joined)
	}
	if strings.Contains(joined, "--session-id") {
		t.Errorf("resume must not also set --session-id: %q", joined)
	}
}

// Resume-latest (no id) in a LAUNCH must be `--continue` (headless "resume most recent"), not bare
// `--resume`, which would open Claude's interactive picker and hang. Interactive `coi shell` keeps
// the picker via BuildCommand; only the launch path rewrites it (#754).
func TestClaudeBuildCommandLaunch_ResumeLatestUsesContinue(t *testing.T) {
	c := NewClaude().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{Resume: true, PromptFile: "/run/p"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd, " ")
	if !strings.Contains(joined, "--continue") {
		t.Errorf("resume-latest launch should use --continue: %q", joined)
	}
	for _, arg := range cmd {
		if arg == "--resume" {
			t.Errorf("resume-latest launch must not emit bare --resume (picker): %q", joined)
		}
	}
}

func TestCodexBuildCommandLaunch_Prompt(t *testing.T) {
	c := NewCodex().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{SessionID: "sid-1", PromptFile: "/run/p"})
	if err != nil {
		t.Fatal(err)
	}
	if got := cmd[len(cmd)-2:]; got[0] != "--" || got[1] != `"$(cat /run/p)"` {
		t.Errorf("prompt must be the trailing positional after --, got %q", cmd)
	}
}

// TestCodexBuildCommandLaunch_ResumeWithPrompt pins the resume+initial-prompt
// rendering (#755). codex's resume subcommand grammar is
// `codex resume [OPTIONS] [SESSION_ID] [PROMPT]` (verified against codex-cli
// 0.152.0, the version coi's installer pulls), so on a resume the initial prompt
// rides as the trailing [PROMPT] positional after the session id — codex accepts
// and acts on it, it is not dropped.
func TestCodexBuildCommandLaunch_ResumeWithPrompt(t *testing.T) {
	c := NewCodex().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{
		SessionID: "new", Resume: true, ResumeSessionID: "sess-abc", PromptFile: "/run/p",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd, " ")
	// `codex resume <id> … "$(cat …)"`: resume subcommand, the id, prompt trailing.
	if !strings.HasPrefix(joined, "codex resume sess-abc") {
		t.Errorf("resume must render `codex resume <id>`: %q", joined)
	}
	if last := cmd[len(cmd)-1]; last != `"$(cat /run/p)"` {
		t.Errorf("prompt must be the trailing [PROMPT] positional, got %q", cmd)
	}
	// Fresh-session flag must not appear on a resume.
	if strings.Contains(joined, "--session-id") {
		t.Errorf("a resume must not pass a fresh --session-id: %q", joined)
	}
}

// TestCodexBuildCommandLaunch_ResumeLatestWithPrompt pins the resume-latest case:
// no id, so `codex resume --last … "$(cat …)"` — the prompt still rides as the
// trailing [PROMPT] positional (#755).
func TestCodexBuildCommandLaunch_ResumeLatestWithPrompt(t *testing.T) {
	c := NewCodex().(ToolWithPrompt)
	cmd, err := c.BuildCommandLaunch(LaunchSpec{
		SessionID: "new", Resume: true, PromptFile: "/run/p",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd, " ")
	if !strings.HasPrefix(joined, "codex resume --last") {
		t.Errorf("resume-latest must render `codex resume --last`: %q", joined)
	}
	if last := cmd[len(cmd)-1]; last != `"$(cat /run/p)"` {
		t.Errorf("prompt must be the trailing [PROMPT] positional, got %q", cmd)
	}
}

func TestCodexBuildCommandLaunch_SystemPromptRejected(t *testing.T) {
	c := NewCodex().(ToolWithPrompt)
	_, err := c.BuildCommandLaunch(LaunchSpec{SystemPromptFile: "/run/s"})
	if err == nil {
		t.Error("codex must reject a system prompt (no such flag)")
	}
}

// opencode intentionally does NOT implement ToolWithPrompt (its interactive
// prompt injection has no clean flag); `coi tool spec` fails loudly for such
// tools when a prompt is requested, so the orchestrator delivers it out-of-band.
func TestOpencodeDoesNotImplementToolWithPrompt(t *testing.T) {
	if _, ok := NewOpencode().(ToolWithPrompt); ok {
		t.Error("opencode should not implement ToolWithPrompt (orchestrator delivers prompt out-of-band)")
	}
}
