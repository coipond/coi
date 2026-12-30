package cli

import (
	"testing"

	"github.com/coipond/coi/internal/tool"
)

// TestShellNoToolFlags verifies that --no-tool and its older name --debug
// both set the same switch, so either one makes the launch run bash.
func TestShellNoToolFlags(t *testing.T) {
	for _, name := range []string{"no-tool", "debug"} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(func() { noTool = false })
			noTool = false

			flag := shellCmd.Flags().Lookup(name)
			if flag == nil {
				t.Fatalf("coi shell has no --%s flag", name)
			}
			if err := flag.Value.Set("true"); err != nil {
				t.Fatalf("set --%s: %v", name, err)
			}
			if !noTool {
				t.Fatalf("--%s did not set noTool", name)
			}
			if cmd := buildCLICommand("sid", false, false, t.TempDir(), "", "/workspace", tool.NewPi()); cmd != "bash" {
				t.Errorf("buildCLICommand with --%s = %q, want %q", name, cmd, "bash")
			}
		})
	}
}

// TestShellWithoutNoToolRunsTheTool verifies that without the flag the
// launch runs the tool's own command.
func TestShellWithoutNoToolRunsTheTool(t *testing.T) {
	t.Cleanup(func() { noTool = false })
	noTool = false

	if cmd := buildCLICommand("sid", false, false, t.TempDir(), "", "/workspace", tool.NewPi()); cmd != "pi" {
		t.Errorf("buildCLICommand without --no-tool = %q, want %q", cmd, "pi")
	}
}
