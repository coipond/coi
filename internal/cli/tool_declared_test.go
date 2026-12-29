package cli

import (
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/tool"
)

// writeToolDefinition writes ~/.coi/tools/<name>/tool.toml under a fresh HOME.
func writeToolDefinition(t *testing.T, name, content string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeFile(t, filepath.Join(home, ".coi", "tools", name, tool.DefinitionFileName), content)
}

// A [tool] name declared in ~/.coi/tools launches with its launch_args, and
// resumes with resume_args and the ID found in the saved config dir.
func TestGetConfiguredTool_DeclaredTool(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	writeToolDefinition(t, "aider", `
binary = "aider"
launch_args = ["--session={session_id}"]
resume_args = ["--chat={session_id}"]
config_dir = ".aider"
[session]
files = "history/*.md"
`)
	cfg := &config.Config{}
	cfg.Tool.Name = "aider"
	tl, err := getConfiguredTool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if cmd := buildCLICommand("sid", false, false, t.TempDir(), "", "/workspace", tl); cmd != "aider --session=sid" {
		t.Errorf("launch command = %q, want %q", cmd, "aider --session=sid")
	}

	sessionsDir := t.TempDir()
	writeFile(t, filepath.Join(sessionsDir, "saved", ".aider", "history", "chat-1.md"), "")
	if cmd := buildCLICommand("sid", true, false, sessionsDir, "saved", "/workspace", tl); cmd != "aider --chat=chat-1" {
		t.Errorf("resume command = %q, want %q", cmd, "aider --chat=chat-1")
	}
}

// An invalid definition is a config error: exit code 5.
func TestGetConfiguredTool_InvalidDeclaredToolExitsConfig(t *testing.T) {
	writeToolDefinition(t, "aider", `binary = "aider; id"`)
	cfg := &config.Config{}
	cfg.Tool.Name = "aider"
	_, err := getConfiguredTool(cfg)
	if got := ExitCodeFor(err); got != 5 {
		t.Errorf("ExitCodeFor(%v) = %d, want 5", err, got)
	}
}
