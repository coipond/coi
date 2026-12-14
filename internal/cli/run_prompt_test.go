package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/spf13/cobra"
)

// newRunPromptCmd returns a cobra command with the prompt flags bound to the
// same package vars runCommand reads, and resets those vars, so each test starts
// clean. Flags are marked "changed" by ParseFlags, which is what
// resolvePromptMode checks.
func newRunPromptCmd(t *testing.T, args []string) *cobra.Command {
	t.Helper()
	runPrompt, runPromptFile, runPromptName = "", "", ""
	cmd := &cobra.Command{Use: "run"}
	cmd.Flags().StringVar(&runPrompt, "prompt", "", "")
	cmd.Flags().StringVar(&runPromptFile, "prompt-file", "", "")
	cmd.Flags().StringVar(&runPromptName, "prompt-name", "", "")
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatalf("ParseFlags(%v): %v", args, err)
	}
	return cmd
}

func exitCode(t *testing.T, err error) int {
	t.Helper()
	var ece *ExitCodeError
	if !errors.As(err, &ece) {
		t.Fatalf("expected *ExitCodeError, got %T: %v", err, err)
	}
	return ece.Code
}

func TestResolvePromptMode_NoFlags(t *testing.T) {
	a := &App{cfg: &config.Config{}}
	cmd := newRunPromptCmd(t, nil)
	s := &runState{}
	if err := a.resolvePromptMode(cmd, s, nil); err != nil {
		t.Fatalf("no prompt flags should be a no-op, got %v", err)
	}
	if s.promptMode {
		t.Error("promptMode should be false with no prompt flags")
	}
}

func TestResolvePromptMode_MutualExclusion(t *testing.T) {
	a := &App{cfg: &config.Config{}}
	cmd := newRunPromptCmd(t, []string{"--prompt", "x", "--prompt-name", "y"})
	err := a.resolvePromptMode(cmd, &runState{}, nil)
	if code := exitCode(t, err); code != 2 {
		t.Errorf("mutual exclusion should exit 2, got %d", code)
	}
}

func TestResolvePromptMode_PositionalRejected(t *testing.T) {
	a := &App{cfg: &config.Config{}}
	cmd := newRunPromptCmd(t, []string{"--prompt", "x"})
	err := a.resolvePromptMode(cmd, &runState{}, []string{"echo", "hi"})
	if code := exitCode(t, err); code != 2 {
		t.Errorf("prompt + positional should exit 2, got %d", code)
	}
}

func TestResolvePromptMode_EmptyPrompt(t *testing.T) {
	a := &App{cfg: &config.Config{}}
	cmd := newRunPromptCmd(t, []string{"--prompt", "   "})
	err := a.resolvePromptMode(cmd, &runState{}, nil)
	if code := exitCode(t, err); code != 2 {
		t.Errorf("empty prompt should exit 2, got %d", code)
	}
}

func TestResolvePromptMode_InlineSuccess(t *testing.T) {
	a := &App{cfg: &config.Config{}}
	cmd := newRunPromptCmd(t, []string{"--prompt", "do the thing"})
	s := &runState{}
	if err := a.resolvePromptMode(cmd, s, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !s.promptMode || s.promptText != "do the thing" || s.promptSessionID == "" {
		t.Errorf("bad state: %+v", s)
	}
	if s.promptTool == nil || s.promptTool.Name() != "claude" {
		t.Errorf("resolved tool should be stored on runState, got %v", s.promptTool)
	}
}

func TestResolvePromptMode_OpencodeAccepted(t *testing.T) {
	a := &App{cfg: &config.Config{Tool: config.ToolConfig{Name: "opencode"}}}
	cmd := newRunPromptCmd(t, []string{"--prompt", "do the thing"})
	s := &runState{}
	if err := a.resolvePromptMode(cmd, s, nil); err != nil {
		t.Fatalf("opencode should run a headless prompt, got %v", err)
	}
	if s.promptTool == nil || s.promptTool.Name() != "opencode" {
		t.Errorf("resolved tool should be opencode, got %v", s.promptTool)
	}
}

func TestResolvePromptMode_UnsupportedToolRejected(t *testing.T) {
	a := &App{cfg: &config.Config{Tool: config.ToolConfig{Name: "codex"}}}
	cmd := newRunPromptCmd(t, []string{"--prompt", "do the thing"})
	err := a.resolvePromptMode(cmd, &runState{}, nil)
	if code := exitCode(t, err); code != 2 {
		t.Errorf("a tool without headless support should exit 2, got %d", code)
	}
	want := `coi run headless prompt mode supports only the claude, goose, opencode and opencode2 tools, or a tool declared in ~/.coi/tools whose tool.toml [prompt] sets headless_args (configured: "codex")`
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

// A declared tool runs a headless prompt only when its [prompt] sets
// headless_args.
func TestResolvePromptMode_DeclaredTool(t *testing.T) {
	tests := []struct {
		name     string
		def      string
		wantCode int
	}{
		{"headless args", "binary = \"ag\"\n[prompt]\nstdin = true\nheadless_args = [\"run\"]\n", 0},
		{"no headless args", "binary = \"ag\"\n[prompt]\nstdin = true\n", 2},
		{"no [prompt]", "binary = \"ag\"\n", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeToolDefinition(t, "ag", tt.def)
			a := &App{cfg: &config.Config{Tool: config.ToolConfig{Name: "ag"}}}
			cmd := newRunPromptCmd(t, []string{"--prompt", "do the thing"})
			s := &runState{}
			err := a.resolvePromptMode(cmd, s, nil)
			if tt.wantCode != 0 {
				if code := exitCode(t, err); code != tt.wantCode {
					t.Errorf("exit code = %d, want %d", code, tt.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolvePromptMode: %v", err)
			}
			if s.promptTool == nil || s.promptTool.Name() != "ag" {
				t.Errorf("resolved tool should be ag, got %v", s.promptTool)
			}
		})
	}
}

func TestResolvePromptMode_GooseAccepted(t *testing.T) {
	a := &App{cfg: &config.Config{Tool: config.ToolConfig{Name: "goose"}}}
	cmd := newRunPromptCmd(t, []string{"--prompt", "do the thing"})
	s := &runState{}
	if err := a.resolvePromptMode(cmd, s, nil); err != nil {
		t.Fatalf("goose should run a headless prompt, got %v", err)
	}
	if s.promptTool == nil || s.promptTool.Name() != "goose" {
		t.Errorf("resolved tool should be goose, got %v", s.promptTool)
	}
}

func TestResolvePromptMode_InteractivePermissionRejected(t *testing.T) {
	a := &App{cfg: &config.Config{Tool: config.ToolConfig{PermissionMode: "interactive"}}}
	cmd := newRunPromptCmd(t, []string{"--prompt", "do it"})
	err := a.resolvePromptMode(cmd, &runState{}, nil)
	if code := exitCode(t, err); code != 2 {
		t.Errorf("interactive permission mode should exit 2, got %d", code)
	}
}

func TestResolvePromptMode_NameSuccess(t *testing.T) {
	a := &App{cfg: &config.Config{Prompts: map[string]config.PromptEntry{
		"quick": {Text: "hello there"},
	}}}
	cmd := newRunPromptCmd(t, []string{"--prompt-name", "quick"})
	s := &runState{}
	if err := a.resolvePromptMode(cmd, s, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !s.promptMode || s.promptText != "hello there" {
		t.Errorf("bad state: %+v", s)
	}
}

func TestResolvePromptMode_NameMissing(t *testing.T) {
	a := &App{cfg: &config.Config{}}
	cmd := newRunPromptCmd(t, []string{"--prompt-name", "nope"})
	err := a.resolvePromptMode(cmd, &runState{}, nil)
	if code := exitCode(t, err); code != 2 {
		t.Errorf("missing prompt name should exit 2, got %d", code)
	}
}

func TestResolvePromptMode_FileSuccess(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "task.md")
	if err := os.WriteFile(f, []byte("from a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: &config.Config{}}
	cmd := newRunPromptCmd(t, []string{"--prompt-file", f})
	s := &runState{}
	if err := a.resolvePromptMode(cmd, s, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s.promptText != "from a file" {
		t.Errorf("promptText = %q", s.promptText)
	}
}

func TestResolvePromptMode_FileMissing(t *testing.T) {
	a := &App{cfg: &config.Config{}}
	cmd := newRunPromptCmd(t, []string{"--prompt-file", "/no/such/file"})
	err := a.resolvePromptMode(cmd, &runState{}, nil)
	if code := exitCode(t, err); code != 2 {
		t.Errorf("missing prompt file should exit 2, got %d", code)
	}
}
