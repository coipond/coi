package health

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/tool"
)

// writeInvalidToolDefinition writes an invalid ~/.coi/tools/aider/tool.toml
// under a fresh HOME.
func writeInvalidToolDefinition(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".coi", "tools", "aider")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, tool.DefinitionFileName), []byte(`binary = "aider; id"`), 0o644); err != nil {
		t.Fatal(err)
	}
}

// An invalid tool definition is reported with its error, not as an unknown
// tool or with Claude's sessions counted instead.
func TestToolChecks_InvalidDeclaredTool(t *testing.T) {
	writeInvalidToolDefinition(t)
	cfg := &config.Config{}
	cfg.Tool.Name = "aider"

	for _, tc := range []struct {
		check HealthCheck
		want  CheckStatus
	}{
		{CheckTool("aider"), StatusFailed},
		{CheckSavedSessions(cfg), StatusWarning},
		{CheckSessionsDirectory(cfg), StatusFailed},
	} {
		if tc.check.Status != tc.want || !strings.Contains(tc.check.Message, "tool.toml") ||
			!strings.Contains(tc.check.Message, "[tool] binary") {
			t.Errorf("%s = %s %q, want %s naming the file and the key", tc.check.Name, tc.check.Status, tc.check.Message, tc.want)
		}
	}
}

// An unknown tool keeps its warning.
func TestCheckTool_UnknownTool(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if c := CheckTool("nope"); c.Status != StatusWarning || c.Message != "Unknown tool: nope" {
		t.Errorf("CheckTool = %s %q, want warning Unknown tool: nope", c.Status, c.Message)
	}
}
