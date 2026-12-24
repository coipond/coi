package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/tool"
)

// failedSaveProfile fills the session's profile the way the shell path
// does: fromDefault and fromResume say the name came only from [defaults]
// or from the resumed session's metadata.
type failedSaveProfile struct {
	name        string
	fromDefault bool
	fromResume  bool
}

// cleanupFailedSave runs Cleanup on a stopped non-persistent container whose
// session save fails (the sessions dir is a file, so it can't be created) and
// returns the cleanup messages, the logged incus calls and the network fake.
func cleanupFailedSave(t *testing.T, name string, keep bool, prof failedSaveProfile) (string, string, *fakeNetworkManager) {
	t.Helper()
	logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
	sessionsDir := filepath.Join(t.TempDir(), "sessions-codex")
	if err := os.WriteFile(sessionsDir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeNetworkManager{}
	var logs []string
	err := Cleanup(CleanupOptions{
		ContainerName:      name,
		SessionID:          "s1",
		SaveSession:        true,
		SessionsDir:        sessionsDir,
		Tool:               tool.NewCodex(),
		NetworkManager:     fake,
		KeepOnFailedSave:   keep,
		ProfileName:        prof.name,
		ProfileFromDefault: prof.fromDefault,
		ProfileFromResume:  prof.fromResume,
		Logger:             func(msg string) { logs = append(logs, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
	calls, _ := os.ReadFile(logPath)
	return strings.Join(logs, "\n"), string(calls), fake
}

func TestCleanup_FailedSaveDeletesAndSaysWhatWasLost(t *testing.T) {
	out, calls, fake := cleanupFailedSave(t, "coi-failed-save-test-0", false, failedSaveProfile{})
	if !strings.Contains(calls, "delete") {
		t.Errorf("container was not deleted; incus calls:\n%s", calls)
	}
	if fake.teardownCalls != 1 {
		t.Errorf("Teardown ran %d times, want 1", fake.teardownCalls)
	}
	for _, want := range []string{
		"Container removed - session data could NOT be saved (failed to create session directory:",
		"the conversation since the last saved copy is lost",
		"keep_on_failed_save = true",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestCleanup_FailedSaveKeepsContainerWhenConfigured(t *testing.T) {
	out, calls, fake := cleanupFailedSave(t, "coi-failed-save-test-1", true, failedSaveProfile{})
	if strings.Contains(calls, "delete") || strings.Contains(calls, "stop") {
		t.Errorf("container was stopped or deleted; incus calls:\n%s", calls)
	}
	if fake.teardownCalls != 1 {
		t.Errorf("Teardown ran %d times, want 1", fake.teardownCalls)
	}
	if strings.Contains(out, "removed") {
		t.Errorf("claimed the container was removed:\n%s", out)
	}
	for _, want := range []string{
		"Container kept (stopped) - session data could NOT be saved (failed to create session directory:",
		"'coi shell --resume=s1'",
		"'coi kill coi-failed-save-test-1'",
		"'coi clean'",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// The kept-container resume command repeats the profile the session ran
// under, except one that came only from [defaults] or from the resumed
// session's metadata: the next launch applies or re-derives those.
func TestCleanup_FailedSaveKeptResumeCommandCarriesProfile(t *testing.T) {
	for i, tc := range []struct {
		name        string
		profile     string
		fromDefault bool
		fromResume  bool
		want        string
	}{
		{"no profile", "", false, false, "'coi shell --resume=s1'"},
		{"chosen profile", "work", false, false, "'coi shell --resume=s1 --profile work'"},
		{"profile is shell-quoted", "my work", false, false, "'coi shell --resume=s1 --profile 'my work''"},
		{"[defaults] profile", "work", true, false, "'coi shell --resume=s1'"},
		{"remembered profile", "work", false, true, "'coi shell --resume=s1'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, _ := cleanupFailedSave(t, fmt.Sprintf("coi-failed-save-prof-%d", i), true,
				failedSaveProfile{name: tc.profile, fromDefault: tc.fromDefault, fromResume: tc.fromResume})
			if !strings.Contains(out, tc.want) {
				t.Errorf("missing %q in:\n%s", tc.want, out)
			}
		})
	}
}

func TestCleanup_KeepOnFailedSaveDeletesWithoutSaveError(t *testing.T) {
	name := "coi-failed-save-test-2"
	logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
	var logs []string
	err := Cleanup(CleanupOptions{
		ContainerName:    name,
		Tool:             tool.NewCodex(),
		KeepOnFailedSave: true,
		Logger:           func(msg string) { logs = append(logs, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
	calls, _ := os.ReadFile(logPath)
	if !strings.Contains(string(calls), "delete") {
		t.Errorf("container was not deleted; incus calls:\n%s\nlogs:\n%s", calls, strings.Join(logs, "\n"))
	}
}

func TestCleanup_ProtectedStoppedKept(t *testing.T) {
	name := "coi-prot-keep-1"
	logPath := fakeLimitsIncusCases(t, name, "", "STOPPED", `  *"config get --expanded `+name+` security.protection.delete"*) echo true ;;
`)
	var logs []string
	fake := &fakeNetworkManager{}
	err := Cleanup(CleanupOptions{
		ContainerName:  name,
		SessionID:      "s1",
		Tool:           tool.NewCodex(),
		NetworkManager: fake,
		Logger:         func(msg string) { logs = append(logs, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
	calls, _ := os.ReadFile(logPath)
	if strings.Contains(string(calls), " delete ") {
		t.Errorf("the protected container was deleted; incus calls:\n%s", calls)
	}
	out := strings.Join(logs, "\n")
	for _, want := range []string{"delete-protected", "coi container unprotect " + name} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
