package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/session"
)

func TestInfoCommand_PrintsSavedAtAtWholeSeconds(t *testing.T) {
	sessionsDir := useTopHome(t)
	writeSessionMetadata(t, sessionsDir, session.SessionMetadata{SessionID: "s1", SavedAt: "2026-03-29T09:00:00.5Z"})

	var err error
	out := captureOutput(t, &os.Stdout, func() { err = infoCommand(infoCmd, []string{"s1"}) })
	if err != nil {
		t.Fatalf("infoCommand() error = %v", err)
	}
	if !strings.Contains(out, "Saved At:       2026-03-29T09:00:00Z\n") {
		t.Errorf("output does not show saved_at at whole seconds:\n%s", out)
	}
}

// The printed resume command must carry --resume=<id>: --resume takes a
// session ID only with "=", the space form resumes the latest session.
func TestInfoCommand_PrintsResumeCommandWithEquals(t *testing.T) {
	sessionsDir := useTopHome(t)
	writeSessionMetadata(t, sessionsDir, session.SessionMetadata{SessionID: "s1"})

	var err error
	out := captureOutput(t, &os.Stdout, func() { err = infoCommand(infoCmd, []string{"s1"}) })
	if err != nil {
		t.Fatalf("infoCommand() error = %v", err)
	}
	if !strings.Contains(out, "Resume:         coi shell --resume=s1\n") {
		t.Errorf("output does not print the resume command with --resume=:\n%s", out)
	}
}
