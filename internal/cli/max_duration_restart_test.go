package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
)

// restartShellState is a shell session on container c whose limits set
// restart_on_max_duration to restart.
func restartShellState(c string, restart *bool) *shellState {
	return &shellState{
		sessionID: "sess-1",
		slotNum:   3,
		result:    &session.SetupResult{ContainerName: c},
		setupOpts: session.SetupOptions{LimitsConfig: &config.LimitsConfig{
			Runtime: config.RuntimeLimits{MaxDuration: "1h", RestartOnMaxDuration: restart},
		}},
	}
}

func TestStoppedForRestart(t *testing.T) {
	on, off := true, false
	reasonCase := func(reason string) string {
		return `  *"config get c1 user.coi.state_reason"*) echo "` + reason + `" ;;
`
	}
	for _, tc := range []struct {
		name       string
		restart    *bool
		reason     string
		background bool
		want       bool
	}{
		{"stopped at max_duration", &on, "max_duration", false, true},
		{"restart off", &off, "max_duration", false, false},
		{"restart unset", nil, "max_duration", false, false},
		{"user exit, no reason", &on, "", false, false},
		{"stopped by the user", &on, "user", false, false},
		{"background session", &on, "max_duration", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeIncusCases(t, "c1", "", "", reasonCase(tc.reason))
			old := background
			background = tc.background
			t.Cleanup(func() { background = old })

			got := stoppedForRestart(context.Background(), restartShellState("c1", tc.restart))
			if got != tc.want {
				t.Errorf("stoppedForRestart = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStoppedForRestart_CancelledContext(t *testing.T) {
	on := true
	fakeIncusCases(t, "c1", "", "", `  *"config get c1 user.coi.state_reason"*) echo max_duration ;;
`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if stoppedForRestart(ctx, restartShellState("c1", &on)) {
		t.Error("an interrupted session must not restart")
	}
}

func TestRestartArgs(t *testing.T) {
	for _, tc := range []struct {
		name string
		argv []string
		want []string
	}{
		{"bare coi", []string{"coi"}, []string{"coi", "--resume=sess-1", "--slot=3"}},
		{
			"after the caller's flags",
			[]string{"coi", "shell", "--slot", "1", "--profile", "p"},
			[]string{"coi", "shell", "--slot", "1", "--profile", "p", "--resume=sess-1", "--slot=3"},
		},
		{
			"replaces an earlier restart's flags",
			[]string{"coi", "shell", "--resume=old", "--slot=1", "--profile", "p"},
			[]string{"coi", "shell", "--profile", "p", "--resume=sess-1", "--slot=3"},
		},
		{
			"keeps --resume= after --",
			[]string{"coi", "shell", "--", "--resume=x"},
			[]string{"coi", "shell", "--resume=sess-1", "--slot=3", "--", "--resume=x"},
		},
		{
			"before --",
			[]string{"coi", "shell", "--", "x"},
			[]string{"coi", "shell", "--resume=sess-1", "--slot=3", "--", "x"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := restartArgs(tc.argv, "sess-1", 3); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("restartArgs = %q, want %q", got, tc.want)
			}
		})
	}
}

// Repeated restarts re-exec with the previous restart's argv: it must not
// grow.
func TestRestartArgs_StableOverRestarts(t *testing.T) {
	argv := []string{"coi", "shell", "--profile", "p"}
	once := restartArgs(argv, "sess-1", 3)
	twice := restartArgs(once, "sess-1", 3)
	if !reflect.DeepEqual(once, twice) {
		t.Errorf("second restart argv = %q, want %q", twice, once)
	}
}

func TestRestartShellSession_ExecsResume(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var gotArgv []string
	old := reexec
	reexec = func(_ string, argv []string, _ []string) error {
		gotArgv = argv
		return errors.New("recorded")
	}
	t.Cleanup(func() { reexec = old })

	err := restartShellSession(restartShellState("c1", nil))
	if err == nil || err.Error() != "recorded" {
		t.Fatalf("err = %v, want the reexec call", err)
	}
	want := restartArgs(os.Args, "sess-1", 3)
	if !reflect.DeepEqual(gotArgv, want) {
		t.Errorf("argv = %q, want %q", gotArgv, want)
	}
}

func TestRestartShellSession_WaitsForTheSupervisor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, lockPath, err := supervisorPaths("c1")
	if err != nil {
		t.Fatal(err)
	}
	held, err := lockSupervisor(lockPath)
	if err != nil || held == nil {
		t.Fatalf("lock: %v", err)
	}
	execed := false
	old := reexec
	reexec = func(string, []string, []string) error { execed = true; return nil }
	t.Cleanup(func() { reexec = old })

	if waitSupervisorExit("c1", 300*time.Millisecond) {
		t.Fatal("waitSupervisorExit = true while the lock is held")
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = held.Close()
	}()
	if err := restartShellSession(restartShellState("c1", nil)); err != nil {
		t.Fatal(err)
	}
	if !execed {
		t.Error("no restart once the supervisor released its lock")
	}
}

// restartWithStuckSupervisor holds c's supervisor lock so the restart's wait
// fails, and returns the error restartShellSession reports to the user.
func restartWithStuckSupervisor(t *testing.T, c string) error {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	_, lockPath, _ := supervisorPaths(c)
	held, err := lockSupervisor(lockPath)
	if err != nil || held == nil {
		t.Fatalf("lock: %v", err)
	}
	t.Cleanup(func() { _ = held.Close() })
	old, oldTimeout := reexec, supervisorExitTimeout
	reexec = func(string, []string, []string) error { t.Error("restarted while the supervisor runs"); return nil }
	supervisorExitTimeout = 200 * time.Millisecond
	t.Cleanup(func() { reexec, supervisorExitTimeout = old, oldTimeout })
	return restartShellSession(restartShellState(c, nil))
}

func TestRestartShellSession_SupervisorStillRunning(t *testing.T) {
	err := restartWithStuckSupervisor(t, "c1")
	if err == nil || !strings.Contains(err.Error(), "coi shell --resume=sess-1") {
		t.Errorf("err = %v, want the manual resume command", err)
	}
}

// The manual resume command repeats the profile the session ran under, except
// one that came only from [defaults] or from the resumed session's metadata:
// the next launch applies or re-derives those.
func TestRestartShellSession_SupervisorStillRunningProfiledResume(t *testing.T) {
	for _, tc := range []struct {
		name        string
		profile     string
		fromDefault bool
		fromResume  bool
		want        string
	}{
		{"no profile", "", false, false, "coi shell --resume=sess-1"},
		{"chosen profile", "work", false, false, "coi shell --resume=sess-1 --profile work"},
		{"profile is shell-quoted", "my work", false, false, "coi shell --resume=sess-1 --profile 'my work'"},
		{"[defaults] profile", "work", true, false, "coi shell --resume=sess-1"},
		{"remembered profile", "work", false, true, "coi shell --resume=sess-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origApp := app
			t.Cleanup(func() { app = origApp })
			app = &App{profile: tc.profile, profileFromDefault: tc.fromDefault, profileFromResume: tc.fromResume}

			err := restartWithStuckSupervisor(t, "c1")
			if err == nil || !strings.HasSuffix(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to end with %q", err, tc.want)
			}
		})
	}
}

// savedClaudeState gives s a Claude tool and a sessions directory whose saved
// state for s holds a transcript with content under projects/<project>
// (no file when content is "").
func savedClaudeState(t *testing.T, s *shellState, project, content string) {
	t.Helper()
	s.toolInstance = tool.NewClaude()
	s.sessionsDir = t.TempDir()
	saveClaudeTranscript(t, s.sessionsDir, s.sessionID, project, content)
}

// saveClaudeTranscript writes a transcript with content into the saved Claude
// state of resumeID under sessionsDir/projects/<project>; an empty content
// creates the directory only: a save with no conversation.
func saveClaudeTranscript(t *testing.T, sessionsDir, resumeID, project, content string) {
	t.Helper()
	projects := filepath.Join(sessionsDir, resumeID, tool.NewClaude().ConfigDirName(), "projects", project)
	if err := os.MkdirAll(projects, 0o755); err != nil {
		t.Fatal(err)
	}
	if content == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(projects, "00000000-0000-0000-0000-000000000001.jsonl"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const restartTestMessage = `{"type":"user","timestamp":"2026-12-10T10:00:00.000Z","message":{"content":"x"}}` + "\n"

func TestNothingToResume(t *testing.T) {
	t.Run("a saved session with no conversation", func(t *testing.T) {
		s := restartShellState("c1", nil)
		savedClaudeState(t, s, "-workspace", `{"type":"mode","mode":"normal"}`+"\n")
		if !nothingToResume(s) {
			t.Error("nothingToResume = false, want true")
		}
	})
	t.Run("a saved conversation", func(t *testing.T) {
		s := restartShellState("c1", nil)
		savedClaudeState(t, s, "-workspace", restartTestMessage)
		if nothingToResume(s) {
			t.Error("nothingToResume = true for a session with a message")
		}
	})
	t.Run("no saved data (a failed save) keeps the resume", func(t *testing.T) {
		s := restartShellState("c1", nil)
		s.toolInstance = tool.NewClaude()
		s.sessionsDir = t.TempDir()
		if nothingToResume(s) {
			t.Error("nothingToResume = true without saved data")
		}
	})
	t.Run("a tool that cannot tell keeps the resume", func(t *testing.T) {
		s := restartShellState("c1", nil)
		s.toolInstance = tool.NewOmp()
		s.sessionsDir = t.TempDir()
		if err := os.MkdirAll(filepath.Join(s.sessionsDir, s.sessionID, s.toolInstance.ConfigDirName()), 0o755); err != nil {
			t.Fatal(err)
		}
		if nothingToResume(s) {
			t.Error("nothingToResume = true for a tool without ConversationChecker")
		}
	})
	t.Run("no tool", func(t *testing.T) {
		if nothingToResume(restartShellState("c1", nil)) {
			t.Error("nothingToResume = true with no tool")
		}
	})
}

// A session whose workspace was mounted at its host path
// (preserve_workspace_path, a linked worktree) saved its conversation under
// the project directory of that path. The restart looks there; a save whose
// conversation sits under another project directory counts as nothing to
// resume: coi does not resume another project's conversation.
func TestNothingToResume_HostPathWorkspace(t *testing.T) {
	t.Run("a conversation under the host-path project", func(t *testing.T) {
		s := restartShellState("c1", nil)
		s.result.ContainerWorkspacePath = "/home/code/proj"
		savedClaudeState(t, s, "-home-code-proj", restartTestMessage)
		if nothingToResume(s) {
			t.Error("nothingToResume = true, want the conversation found")
		}
	})
	t.Run("a conversation under another project is nothing to resume", func(t *testing.T) {
		s := restartShellState("c1", nil)
		savedClaudeState(t, s, "-home-code-proj", restartTestMessage)
		if !nothingToResume(s) {
			t.Error("nothingToResume = false, want a fresh start: coi does not resume another project's conversation")
		}
	})
}

func TestFreshArgs(t *testing.T) {
	argv := []string{"coi", "shell", "--resume=old", "--profile", "p", "--continue", "--slot=2", "--resume", "--", "--resume=x"}
	want := []string{"coi", "shell", "--profile", "p", "--slot=3", "--", "--resume=x"}
	if got := freshArgs(argv, 3); !reflect.DeepEqual(got, want) {
		t.Errorf("freshArgs = %q, want %q", got, want)
	}
}

func TestRestartShellSession_StartsFreshWithNothingToResume(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var gotArgv []string
	old := reexec
	reexec = func(_ string, argv []string, _ []string) error {
		gotArgv = argv
		return errors.New("recorded")
	}
	t.Cleanup(func() { reexec = old })

	s := restartShellState("c1", nil)
	savedClaudeState(t, s, "-workspace", "")
	if err := restartShellSession(s); err == nil || err.Error() != "recorded" {
		t.Fatalf("err = %v, want the reexec call", err)
	}
	if want := freshArgs(os.Args, 3); !reflect.DeepEqual(gotArgv, want) {
		t.Errorf("argv = %q, want a fresh start %q", gotArgv, want)
	}
}

func TestRestartShellSession_ResumesASavedConversation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var gotArgv []string
	old := reexec
	reexec = func(_ string, argv []string, _ []string) error {
		gotArgv = argv
		return errors.New("recorded")
	}
	t.Cleanup(func() { reexec = old })

	s := restartShellState("c1", nil)
	savedClaudeState(t, s, "-workspace", restartTestMessage)
	if err := restartShellSession(s); err == nil || err.Error() != "recorded" {
		t.Fatalf("err = %v, want the reexec call", err)
	}
	if want := restartArgs(os.Args, "sess-1", 3); !reflect.DeepEqual(gotArgv, want) {
		t.Errorf("argv = %q, want the resume %q", gotArgv, want)
	}
}
