package cli

import (
	"testing"

	"github.com/coipond/coi/internal/tool"
)

// TestBuildCLICommand_Opencode_NewSession verifies that opencode gets a bare
// command when starting a new session (no resume flags).
func TestBuildCLICommand_Opencode_NewSession(t *testing.T) {
	oc := tool.NewOpencode()
	cmd := buildCLICommand("session-1", false, false, "/tmp/sessions", "", "/workspace", oc)
	if cmd != "opencode --auto" {
		t.Errorf("buildCLICommand(new session) = %q, want %q", cmd, "opencode --auto")
	}
}

// TestBuildCLICommand_Opencode_Resume verifies that opencode gets --continue
// when resuming without a specific session ID.
func TestBuildCLICommand_Opencode_Resume(t *testing.T) {
	oc := tool.NewOpencode()
	cmd := buildCLICommand("", true, false, "/tmp/sessions", "prev-session", "/workspace", oc)
	if cmd != "opencode --auto --continue" {
		t.Errorf("buildCLICommand(resume) = %q, want %q", cmd, "opencode --auto --continue")
	}
}

// TestBuildCLICommand_Opencode_RestoreOnly verifies that opencode gets --continue
// when restoring from saved state (ephemeral container recreation).
func TestBuildCLICommand_Opencode_RestoreOnly(t *testing.T) {
	oc := tool.NewOpencode()
	cmd := buildCLICommand("", false, true, "/tmp/sessions", "prev-session", "/workspace", oc)
	if cmd != "opencode --auto --continue" {
		t.Errorf("buildCLICommand(restoreOnly) = %q, want %q", cmd, "opencode --auto --continue")
	}
}

// TestBuildCLICommand_Opencode_DummyMode verifies that the dummy mode override
// replaces "opencode" with "dummy" (used in CI/testing).
func TestBuildCLICommand_Opencode_DummyMode(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "1")

	oc := tool.NewOpencode()
	cmd := buildCLICommand("session-1", false, false, "/tmp/sessions", "", "/workspace", oc)
	if cmd != "dummy --auto" {
		t.Errorf("buildCLICommand(dummy) = %q, want %q", cmd, "dummy --auto")
	}
}

// TestBuildCLICommand_Opencode_DummyModeResume verifies dummy override preserves
// resume flags.
func TestBuildCLICommand_Opencode_DummyModeResume(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "1")

	oc := tool.NewOpencode()
	cmd := buildCLICommand("", true, false, "/tmp/sessions", "prev-session", "/workspace", oc)
	if cmd != "dummy --auto --continue" {
		t.Errorf("buildCLICommand(dummy resume) = %q, want %q", cmd, "dummy --auto --continue")
	}
}

// TestMergeToolEnv_Opencode verifies that opencode adds no env (its data dirs
// are host mounts, #929) and leaves the existing env alone.
func TestMergeToolEnv_Opencode(t *testing.T) {
	env := map[string]string{"HOME": "/home/code"}
	oc := tool.NewOpencode()
	mergeToolEnv(env, oc, "/workspace")

	if _, ok := env["XDG_DATA_HOME"]; ok {
		t.Errorf("XDG_DATA_HOME = %q, want unset", env["XDG_DATA_HOME"])
	}
	if _, ok := env["XDG_STATE_HOME"]; ok {
		t.Errorf("XDG_STATE_HOME = %q, want unset", env["XDG_STATE_HOME"])
	}
	if env["HOME"] != "/home/code" {
		t.Errorf("HOME = %q, want %q", env["HOME"], "/home/code")
	}
}

// TestMergeToolEnv_Claude verifies that Claude (no ToolWithContainerEnv) doesn't
// add extra env vars.
func TestMergeToolEnv_Claude(t *testing.T) {
	env := map[string]string{"HOME": "/home/code"}
	cl := tool.NewClaude()
	mergeToolEnv(env, cl, "/workspace")

	if _, ok := env["XDG_DATA_HOME"]; ok {
		t.Error("Claude should not set XDG_DATA_HOME")
	}
}
