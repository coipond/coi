package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
	"github.com/spf13/cobra"
)

func TestBuildToolSpecCommand_ClaudeNative(t *testing.T) {
	argv, prompt, err := buildToolSpecCommand(tool.NewClaude(), tool.LaunchSpec{
		SessionID: "sid", PromptFile: "/run/p", SystemPromptFile: "/run/s",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "--session-id sid") {
		t.Errorf("missing --session-id: %q", joined)
	}
	if !strings.Contains(joined, "--append-system-prompt-file /run/s") {
		t.Errorf("missing system prompt: %q", joined)
	}
	if argv[len(argv)-1] != "</run/p" {
		t.Errorf("prompt must be the trailing stdin redirect: %q", joined)
	}
	// Claude embeds the prompt, so there's no out-of-band prompt.
	if prompt != "" {
		t.Errorf("embedding tool must not surface an out-of-band prompt, got %q", prompt)
	}
}

// --continue discovery looks in the projects directory of the container's
// workspace path: a session saved with the workspace at its host path is
// found by that path, and not from /workspace.
func TestDiscoverResumeSessionID_ClaudeHostPathProject(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000001"
	message := `{"type":"user","timestamp":"2026-12-10T10:00:00.000Z","message":{"content":"x"}}` + "\n"
	cl := tool.NewClaude()
	sessions := t.TempDir()
	saveClaudeTranscript(t, sessions, "coi-id", "-home-code-proj", message)
	if got := discoverResumeSessionID(cl, sessions, "coi-id", "/home/code/proj"); got != id {
		t.Errorf("discoverResumeSessionID() = %q, want %q", got, id)
	}
	if got := discoverResumeSessionID(cl, sessions, "coi-id", "/workspace"); got != "" {
		t.Errorf("discoverResumeSessionID() = %q, want \"\" from another project", got)
	}
}

// `coi tool spec --continue` discovers against the container's workspace
// device path: a session saved with the workspace mounted at its host path
// is resumed by that path; from a /workspace device the same save is not
// found and the spec starts fresh.
func TestToolSpecCommand_ClaudeContinuePerWorkspaceDevicePath(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	const id = "00000000-0000-0000-0000-000000000001"
	message := `{"type":"user","timestamp":"2026-12-10T10:00:00.000Z","message":{"content":"x"}}` + "\n"

	tests := []struct {
		name       string
		devicePath string // "" leaves the device unread: the /workspace fallback
		wantResume bool
	}{
		{"host-path device", "/home/code/proj", true},
		{"default device", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			cases := `  *"exec spec-1 -- id -u code"*) echo 1000 ;;
`
			if tt.devicePath != "" {
				cases += `  *"config device get spec-1 workspace path"*) echo ` + tt.devicePath + ` ;;
`
			}
			fakeIncusCases(t, "spec-1", "", "RUNNING", cases)

			sessions := filepath.Join(home, ".coi", "sessions-claude")
			saveClaudeTranscript(t, sessions, "coi-id", "-home-code-proj", message)

			toolSpecContainer, toolSpecSessionID, toolSpecContinue, toolSpecJSON = "spec-1", "sid", "coi-id", true
			t.Cleanup(func() {
				toolSpecContainer, toolSpecSessionID, toolSpecContinue, toolSpecResumeID, toolSpecJSON = "", "", "", "", false
			})
			cmd := &cobra.Command{}
			cmd.Flags().String("continue", "", "")
			cmd.Flags().String("resume-id", "", "")
			cmd.Flags().Bool("resume", false, "")
			if err := cmd.Flags().Set("continue", "coi-id"); err != nil {
				t.Fatal(err)
			}

			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			old := os.Stdout
			os.Stdout = pw
			callErr := (&App{cfg: config.GetDefaultConfig()}).toolSpecCommand(cmd)
			os.Stdout = old
			pw.Close()
			out, readErr := io.ReadAll(pr)
			pr.Close()
			if callErr != nil {
				t.Fatalf("toolSpecCommand() error = %v", callErr)
			}
			if readErr != nil {
				t.Fatalf("reading stdout: %v", readErr)
			}

			var res toolSpecResult
			if err := json.Unmarshal(bytes.TrimSpace(out), &res); err != nil {
				t.Fatalf("spec output is not the JSON spec: %q: %v", out, err)
			}
			joined := strings.Join(res.Command, " ")
			if tt.wantResume {
				if !strings.Contains(joined, "--resume "+id) {
					t.Errorf("spec command = %q, want the resume of %s from the host-path project", joined, id)
				}
			} else if strings.Contains(joined, "--resume") {
				t.Errorf("spec command = %q, want a fresh start: the save is not of the /workspace project", joined)
			}
		})
	}
}

func TestBuildToolSpecCommand_DummyOverride(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "1")
	argv, _, err := buildToolSpecCommand(tool.NewClaude(), tool.LaunchSpec{SessionID: "sid"})
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) == 0 || argv[0] != "dummy" {
		t.Errorf("dummy override should replace the binary, got: %v", argv)
	}
}

// buildToolLaunchArgv (used by `coi run --prompt`) must NOT apply the dummy
// override — the dummy image installs the stub as `claude`, so rewriting argv[0]
// to "dummy" would exec a nonexistent command (#701 review).
func TestBuildToolLaunchArgv_NoDummyOverride(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "1")
	argv, _, err := buildToolLaunchArgv(tool.NewClaude(), tool.LaunchSpec{SessionID: "sid", Print: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) == 0 || argv[0] != "claude" {
		t.Errorf("prompt-mode launch must keep the real binary name, got: %v", argv)
	}
}

// `coi run --prompt` on opencode (Print) uses `opencode run <prompt-file`, while
// `coi tool spec` (no Print) keeps the out-of-band prompt.
func TestBuildToolLaunchArgv_OpencodePrint(t *testing.T) {
	argv, prompt, err := buildToolLaunchArgv(tool.NewOpencode(), tool.LaunchSpec{
		SessionID: "sid", PromptFile: "/run/p", Print: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != `opencode run --auto </run/p` {
		t.Errorf("opencode print launch = %q", got)
	}
	if prompt != "" {
		t.Errorf("opencode run embeds the prompt; no out-of-band prompt expected, got %q", prompt)
	}
}

func TestBuildToolSpecCommand_CodexPrompt(t *testing.T) {
	// Codex embeds the prompt as a trailing positional and has no system prompt.
	argv, prompt, err := buildToolSpecCommand(tool.NewCodex(), tool.LaunchSpec{
		SessionID: "sid", PromptFile: "/run/p",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := argv[len(argv)-2:]; got[0] != "--" || got[1] != `"$(cat /run/p)"` {
		t.Errorf("codex prompt must be trailing cat-subst after --: %v", argv)
	}
	if prompt != "" {
		t.Errorf("codex embeds the prompt; no out-of-band prompt expected, got %q", prompt)
	}
	if _, _, err := buildToolSpecCommand(tool.NewCodex(), tool.LaunchSpec{
		SessionID: "sid", SystemPromptFile: "/run/s",
	}); err == nil {
		t.Error("codex must reject a system prompt (no such flag)")
	}
}

// A codex prompt over one argument's limit (128 KiB) can't ride in the
// command, and interactive codex refuses a non-terminal stdin: the command
// goes without it and the staged path comes back out-of-band.
func TestBuildToolSpecCommand_CodexLargePromptOutOfBand(t *testing.T) {
	argv, prompt, err := buildToolSpecCommand(tool.NewCodex(), tool.LaunchSpec{
		SessionID: "sid", PromptFile: "/run/p", PromptSize: 200 * 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range argv {
		if arg == "--" || strings.Contains(arg, "/run/p") {
			t.Errorf("codex command must not carry the large prompt: %v", argv)
		}
	}
	if prompt != "/run/p" {
		t.Errorf("expected out-of-band prompt path /run/p, got %q", prompt)
	}
}

func TestBuildToolSpecCommand_ToolWithoutPromptOutOfBand(t *testing.T) {
	// opencode doesn't implement ToolWithPrompt: the prompt can't ride in argv,
	// so it comes back as the out-of-band prompt (the staged file path), not in
	// the command and not dropped.
	argv, prompt, err := buildToolSpecCommand(tool.NewOpencode(), tool.LaunchSpec{
		SessionID: "sid", PromptFile: "/run/p",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) == 0 {
		t.Error("expected a base command for opencode")
	}
	if strings.Contains(strings.Join(argv, " "), "$(cat") {
		t.Errorf("opencode must not embed the prompt in argv: %v", argv)
	}
	if prompt != "/run/p" {
		t.Errorf("expected out-of-band prompt path /run/p, got %q", prompt)
	}
	// A system prompt on a tool without one is still rejected loudly.
	if _, _, err := buildToolSpecCommand(tool.NewOpencode(), tool.LaunchSpec{
		SessionID: "sid", SystemPromptFile: "/run/s",
	}); err == nil {
		t.Error("a system prompt on a tool without support must error")
	}
	// With no prompt, the base command is fine and there's nothing out-of-band.
	argv, prompt, err = buildToolSpecCommand(tool.NewOpencode(), tool.LaunchSpec{SessionID: "sid"})
	if err != nil {
		t.Fatalf("no-prompt launch for opencode should succeed: %v", err)
	}
	if len(argv) == 0 || prompt != "" {
		t.Errorf("no-prompt opencode: want base cmd and empty prompt, got argv=%v prompt=%q", argv, prompt)
	}
}

// A declared tool embeds the prompt as its [prompt] declares; without
// [prompt] the prompt goes out-of-band.
func TestBuildToolSpecCommand_DeclaredTool(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	writeToolDefinition(t, "ag", "binary = \"ag\"\n[prompt]\nargs = [\"--message-file={prompt_file}\"]\n")
	tl, err := tool.Get("ag")
	if err != nil {
		t.Fatal(err)
	}
	argv, prompt, err := buildToolSpecCommand(tl, tool.LaunchSpec{SessionID: "sid", PromptFile: "/run/p"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != "ag --message-file=/run/p" || prompt != "" {
		t.Errorf("declared prompt: argv=%q prompt=%q, want the prompt file in argv and no out-of-band prompt", got, prompt)
	}

	writeToolDefinition(t, "ag", "binary = \"ag\"\n")
	if tl, err = tool.Get("ag"); err != nil {
		t.Fatal(err)
	}
	argv, prompt, err = buildToolSpecCommand(tl, tool.LaunchSpec{SessionID: "sid", PromptFile: "/run/p"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != "ag" || prompt != "/run/p" {
		t.Errorf("no [prompt]: argv=%q prompt=%q, want the base command and the out-of-band prompt", got, prompt)
	}
	if _, _, err := buildToolSpecCommand(tl, tool.LaunchSpec{SessionID: "sid", SystemPromptFile: "/run/s"}); err == nil {
		t.Error("a system prompt on a declared tool must error")
	}
}

func TestBuildToolSpecCommand_ResumeIDClaude(t *testing.T) {
	// --resume-id renders as claude's `--resume <id>`, replacing --session-id.
	argv, _, err := buildToolSpecCommand(tool.NewClaude(), tool.LaunchSpec{
		SessionID: "new-run", Resume: true, ResumeSessionID: "sess-abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "--resume sess-abc") {
		t.Errorf("claude resume-id must render `--resume <id>`: %q", joined)
	}
	if strings.Contains(joined, "--session-id") {
		t.Errorf("a resume must not also pass --session-id: %q", joined)
	}
}

func TestBuildToolSpecCommand_ResumeIDCodex(t *testing.T) {
	// --resume-id renders as codex's `resume <id>`.
	argv, _, err := buildToolSpecCommand(tool.NewCodex(), tool.LaunchSpec{
		SessionID: "new-run", Resume: true, ResumeSessionID: "sess-abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(argv, " "); !strings.Contains(joined, "resume sess-abc") {
		t.Errorf("codex resume-id must render `resume <id>`: %q", joined)
	}
}

func TestBuildToolSpecCommand_ResumeLatest(t *testing.T) {
	// --resume (no id): claude renders `--continue` (headless "resume most recent" - bare
	// `--resume` would open the interactive picker and hang, #754), codex `resume --last`.
	argvC, _, err := buildToolSpecCommand(tool.NewClaude(), tool.LaunchSpec{SessionID: "n", Resume: true})
	if err != nil {
		t.Fatal(err)
	}
	if jc := strings.Join(argvC, " "); !strings.Contains(jc, "--continue") || strings.Contains(jc, "--session-id") {
		t.Errorf("claude resume-latest: want --continue and no --session-id, got %q", jc)
	}
	for _, a := range argvC {
		if a == "--resume" {
			t.Errorf("claude resume-latest launch must not emit bare --resume (picker): %v", argvC)
		}
	}
	argvX, _, err := buildToolSpecCommand(tool.NewCodex(), tool.LaunchSpec{SessionID: "n", Resume: true})
	if err != nil {
		t.Fatal(err)
	}
	if jx := strings.Join(argvX, " "); !strings.Contains(jx, "resume --last") {
		t.Errorf("codex resume-latest: want `resume --last`, got %q", jx)
	}
}

func TestCountTrue(t *testing.T) {
	cases := []struct {
		in   []bool
		want int
	}{
		{[]bool{}, 0},
		{[]bool{false, false}, 0},
		{[]bool{true, false, false}, 1},
		{[]bool{true, true, false}, 2},
		{[]bool{true, true, true}, 3},
	}
	for _, c := range cases {
		if got := countTrue(c.in...); got != c.want {
			t.Errorf("countTrue(%v) = %d, want %d", c.in, got, c.want)
		}
	}
}

// bashExecManager runs container execs in a local bash, so commands act on a
// temp dir standing in for the container home. session's fakeShellManager is
// test-only there, so it cannot be reused here.
type bashExecManager struct {
	container.ContainerManager
}

func (f bashExecManager) ExecCommand(cmd string, _ container.ExecCommandOptions) (string, error) {
	out, err := exec.Command("bash", "-c", cmd).CombinedOutput()
	return string(out), err
}

// TestEnsureContainerRunsDir_ChownsCreatedDirs: a missing ~/.coi and the runs
// dir go to the resolved run uid (not container.CodeUID); runs is chowned
// even when it exists, an existing ~/.coi keeps its owner.
func TestEnsureContainerRunsDir_ChownsCreatedDirs(t *testing.T) {
	const uid = 1234
	home := t.TempDir()
	bin := t.TempDir()
	logPath := filepath.Join(bin, "chown.log")
	script := "#!/bin/sh\necho \"$*\" >> " + container.ShellQuote(logPath) + "\n"
	if err := os.WriteFile(filepath.Join(bin, "chown"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	coiDir := filepath.Join(home, ".coi")
	runsDir := filepath.Join(coiDir, "runs")
	for range 2 {
		got, err := ensureContainerRunsDir(bashExecManager{}, home, uid)
		if err != nil {
			t.Fatalf("ensureContainerRunsDir: %v", err)
		}
		if got != runsDir {
			t.Errorf("runsDir = %q, want %q", got, runsDir)
		}
	}

	want := fmt.Sprintf("%[1]d:%[1]d %[2]s\n%[1]d:%[1]d %[3]s\n%[1]d:%[1]d %[3]s\n", uid, coiDir, runsDir)
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("chown never ran: %v", err)
	}
	if string(log) != want {
		t.Errorf("chown calls = %q, want %q", log, want)
	}
}

// ExecScript records the script like ExecCommand: a guest script travels on
// stdin, the tests inspect the same text.
func (f bashExecManager) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	return f.ExecCommand(script, opts)
}
