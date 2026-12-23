package cli

import (
	"os"
	"path/filepath"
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

// Only an explicit --profile belongs in the printed resume command, not a
// profile named by [defaults] or by the session's metadata.
func TestInfoCommand_ResumeCommandProfile(t *testing.T) {
	const codexProfile = "[tool]\nname = \"codex\"\n"
	tests := []struct {
		name        string
		userConfig  string
		sessionsDir string
		args        []string
		want        string
	}{
		{"explicit profile", "", "sessions-codex", []string{"--profile", "work"}, "coi shell --resume=s1 --profile work"},
		{"explicit profile is shell-quoted", "", "sessions-codex", []string{"--profile", "my work"}, "coi shell --resume=s1 --profile 'my work'"},
		{"no profile", "", "sessions-claude", nil, "coi shell --resume=s1"},
		{"empty profile", "", "sessions-claude", []string{"--profile", ""}, "coi shell --resume=s1"},
		{"[defaults] profile", "[defaults]\nprofile = \"work\"\n", "sessions-claude", nil, "coi shell --resume=s1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, map[string]string{"work": codexProfile, "my work": codexProfile}, tt.userConfig)
			sessionsDir := filepath.Join(os.Getenv("HOME"), ".coi", tt.sessionsDir)
			writeSessionMetadata(t, sessionsDir, session.SessionMetadata{SessionID: "s1", ProfileName: "work"})

			var err error
			out := captureOutput(t, &os.Stdout, func() { err = executeArgs(t, append([]string{"info", "s1"}, tt.args...)...) })
			if err != nil {
				t.Fatalf("coi info: %v", err)
			}
			if !strings.Contains(out, "Resume:         "+tt.want+"\n") {
				t.Errorf("output does not print %q as the resume command:\n%s", tt.want, out)
			}
		})
	}
}
