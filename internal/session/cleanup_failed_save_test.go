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

// `coi clean` can delete a non-slot container while its session is being
// saved (the cleanup lock guards slot names only). The keep-on-failed-save
// report must not claim a container that is gone was kept: it says the
// container was removed and the conversation since the last save is lost.
func TestCleanup_FailedSaveContainerGoneDuringSave(t *testing.T) {
	name := "coi-mybox"
	cases := `  *" exec "*"coi-tar-pull"*) touch $d/gone; echo "Error: Instance not found" >&2; exit 1 ;;
  *" file "*) echo "Error: Instance not found" >&2; exit 1 ;;
  *"list "*"--columns=ns"*) [ -f $d/gone ] || echo ` + name + `,STOPPED ;;
  *"list "*"--columns=n"*) [ -f $d/gone ] || echo ` + name + ` ;;
`
	fakeLimitsIncusCases(t, name, "", "STOPPED", cases)
	fake := &fakeNetworkManager{}
	var logs []string
	err := Cleanup(CleanupOptions{
		ContainerName:    name,
		SessionID:        "s1",
		SaveSession:      true,
		SessionsDir:      t.TempDir(),
		Tool:             tool.NewCodex(),
		NetworkManager:   fake,
		KeepOnFailedSave: true,
		Logger:           func(msg string) { logs = append(logs, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
	out := strings.Join(logs, "\n")
	if strings.Contains(out, "Container kept") {
		t.Errorf("must not claim a container deleted during the save was kept:\n%s", out)
	}
	for _, want := range []string{
		"Container was removed during the save - session data could NOT be saved",
		"the conversation since the last saved copy is lost",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if fake.teardownCalls != 1 {
		t.Errorf("Teardown ran %d times, want 1", fake.teardownCalls)
	}
}

// When Incus cannot answer the re-check, Cleanup cannot prove the container
// is gone: it keeps the "kept" report instead of claiming a removal it did
// not see. The fake lists the container once (the exists read), hides it for
// the state checks (the save's pulls fail, so the save fails), and errors on
// the keep branch's re-check.
func TestCleanup_FailedSaveContainerUnreachableAtRecheck(t *testing.T) {
	name := "coi-mybox-unreachable"
	cases := `  *" exec "*"coi-tar-pull"*) echo "Error: Instance not found" >&2; exit 1 ;;
  *" file "*) echo "Error: Instance not found" >&2; exit 1 ;;
  *"list "*"--columns=ns"*) n=0; [ -f $d/n ] || echo 0 > $d/n; n=$(( $(cat $d/n) + 1 )); echo $n > $d/n
     if [ $n -eq 1 ]; then echo ` + name + `,STOPPED; elif [ $n -ge 5 ]; then echo "Error: daemon down" >&2; exit 1; fi ;;
`
	fakeLimitsIncusCases(t, name, "", "STOPPED", cases)
	var logs []string
	err := Cleanup(CleanupOptions{
		ContainerName:    name,
		SessionID:        "s1",
		SaveSession:      true,
		SessionsDir:      t.TempDir(),
		Tool:             tool.NewCodex(),
		KeepOnFailedSave: true,
		Logger:           func(msg string) { logs = append(logs, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
	out := strings.Join(logs, "\n")
	if !strings.Contains(out, "Container kept (stopped) - session data could NOT be saved") {
		t.Errorf("an unreadable re-check must keep the kept-report:\n%s", out)
	}
	if strings.Contains(out, "removed during the save") {
		t.Errorf("must not claim a removal Incus did not confirm:\n%s", out)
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

// A persistent container's only clean path is --include-persistent, and that
// path can delete it while its session is being saved: the "Container kept
// (stopped)" report must not claim a container that is gone. The removal is
// reported with the save outcome — here the save failed, so the conversation
// since the last saved copy is lost.
func TestCleanup_FailedSavePersistentContainerGoneDuringSave(t *testing.T) {
	name := "coi-mybox-persistent"
	cases := `  *" exec "*"coi-tar-pull"*) touch $d/gone; echo "Error: Instance not found" >&2; exit 1 ;;
  *" file "*) echo "Error: Instance not found" >&2; exit 1 ;;
  *"list "*"--columns=ns"*) [ -f $d/gone ] || echo ` + name + `,STOPPED ;;
  *"list "*"--columns=n"*) [ -f $d/gone ] || echo ` + name + ` ;;
`
	fakeLimitsIncusCases(t, name, "", "STOPPED", cases)
	var logs []string
	err := Cleanup(CleanupOptions{
		ContainerName: name,
		SessionID:     "s1",
		SaveSession:   true,
		SessionsDir:   t.TempDir(),
		Tool:          tool.NewCodex(),
		Persistent:    true,
		Logger:        func(msg string) { logs = append(logs, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
	out := strings.Join(logs, "\n")
	if strings.Contains(out, "Container kept") {
		t.Errorf("must not claim a container deleted during the save was kept:\n%s", out)
	}
	for _, want := range []string{
		"Container was removed during the save - session data could NOT be saved",
		"the conversation since the last saved copy is lost",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// Same race with a successful save: the container is deleted after the save
// pulled the conversation, so the report says it was removed and the data is
// saved for --resume, not that the container is kept.
func TestCleanup_PersistentContainerGoneAfterSave(t *testing.T) {
	name := "coi-mybox-persistent-ok"
	cases := `  *" exec "*"coi-tar-pull"*) touch $d/gone; exec tar -C $d/home -cf - "${*##* }" ;;
  *"list "*"--columns=ns"*) [ -f $d/gone ] || echo ` + name + `,STOPPED ;;
  *"list "*"--columns=n"*) [ -f $d/gone ] || echo ` + name + ` ;;
`
	logPath := fakeLimitsIncusCases(t, name, "", "STOPPED", cases)
	writeCodexHome(t, filepath.Dir(logPath))
	var logs []string
	err := Cleanup(CleanupOptions{
		ContainerName: name,
		SessionID:     "s1",
		SaveSession:   true,
		SessionsDir:   t.TempDir(),
		Tool:          tool.NewCodex(),
		Persistent:    true,
		Logger:        func(msg string) { logs = append(logs, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
	out := strings.Join(logs, "\n")
	if strings.Contains(out, "Container kept") {
		t.Errorf("must not claim a container deleted after the save was kept:\n%s", out)
	}
	for _, want := range []string{
		"Container was removed during the session - session data was saved for --resume or there was nothing to save",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// When Incus cannot answer the persistent kept-report's re-check, Cleanup
// cannot prove the container is gone: the kept-report stands, as in the
// non-persistent case. The fake answers every read but the re-check, which
// comes last and finds the daemon down.
func TestCleanup_PersistentContainerUnreachableAtRecheck(t *testing.T) {
	name := "coi-mybox-persistent-down"
	cases := `  *" exec "*"coi-tar-pull"*) exec tar -C $d/home -cf - "${*##* }" ;;
  *"list "*"--columns=ns"*) n=0; [ -f $d/n ] || echo 0 > $d/n; n=$(( $(cat $d/n) + 1 )); echo $n > $d/n
     [ $n -ge 5 ] && { echo "Error: daemon down" >&2; exit 1; }; echo ` + name + `,STOPPED ;;
  *"list "*"--columns=n"*) echo ` + name + ` ;;
`
	logPath := fakeLimitsIncusCases(t, name, "", "STOPPED", cases)
	writeCodexHome(t, filepath.Dir(logPath))
	var logs []string
	err := Cleanup(CleanupOptions{
		ContainerName: name,
		SessionID:     "s1",
		SaveSession:   true,
		SessionsDir:   t.TempDir(),
		Tool:          tool.NewCodex(),
		Persistent:    true,
		Logger:        func(msg string) { logs = append(logs, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
	out := strings.Join(logs, "\n")
	if !strings.Contains(out, "Container kept (stopped)") {
		t.Errorf("an unreadable re-check must keep the kept-report:\n%s", out)
	}
	if strings.Contains(out, "removed") {
		t.Errorf("must not claim a removal Incus did not confirm:\n%s", out)
	}
}
