package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/tool"
)

// cleanupStoppedSession runs an ephemeral session's Cleanup on a stopped
// container whose user.coi.persistent key is key, saving a codex session.
// It returns the logged incus calls, Cleanup's log lines, the network
// teardown count and the saved metadata.
func cleanupStoppedSession(t *testing.T, key string) (calls, logs string, teardowns int, md *SessionMetadata) {
	t.Helper()
	name := "coi-persisted-cleanup-1"
	logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
	dir := filepath.Dir(logPath)
	for path, content := range map[string]string{
		filepath.Join(dir, "keys", "user.coi.persistent"):   key,
		filepath.Join(dir, "home", ".codex", "config.toml"): "x",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sessionsDir := t.TempDir()
	fake := &fakeNetworkManager{}
	var lines []string
	err := Cleanup(CleanupOptions{
		ContainerName:  name,
		SessionID:      "s1",
		Persistent:     false,
		SaveSession:    true,
		SessionsDir:    sessionsDir,
		Tool:           tool.NewCodex(),
		NetworkManager: fake,
		Logger:         func(msg string) { lines = append(lines, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	md, err = LoadSessionMetadata(filepath.Join(sessionsDir, "s1", "metadata.json"))
	if err != nil {
		t.Fatalf("no saved metadata: %v\nlog:\n%s", err, strings.Join(lines, "\n"))
	}
	return string(b), strings.Join(lines, "\n"), fake.teardownCalls, md
}

// `coi persist` on a running ephemeral session sets the key; the session's
// own cleanup after a poweroff must keep the container and save the
// metadata as persistent, so --resume inherits it.
func TestCleanup_KeepsContainerConvertedByPersist(t *testing.T) {
	calls, logs, teardowns, md := cleanupStoppedSession(t, "true")
	if strings.Contains(calls, "delete ") {
		t.Errorf("container deleted after coi persist; calls:\n%s", calls)
	}
	if teardowns != 0 {
		t.Errorf("network torn down %d times for a kept container", teardowns)
	}
	if !strings.Contains(logs, "Container kept (stopped)") {
		t.Errorf("want the kept (stopped) message; log:\n%s", logs)
	}
	if !md.Persistent {
		t.Error("saved metadata persistent = false; want true")
	}
}

// Without the key the stopped ephemeral container is still removed.
func TestCleanup_RemovesStoppedEphemeralContainer(t *testing.T) {
	calls, _, teardowns, md := cleanupStoppedSession(t, "false")
	if !strings.Contains(calls, "delete ") {
		t.Errorf("stopped ephemeral container not deleted; calls:\n%s", calls)
	}
	if teardowns != 1 {
		t.Errorf("network torn down %d times; want 1", teardowns)
	}
	if md.Persistent {
		t.Error("saved metadata persistent = true; want false")
	}
}

// A mark that cannot be read could say persistent: the stopped ephemeral
// container is kept with a warning naming it, while the session save still
// runs and nothing is deleted.
func TestCleanup_KeepsContainerWhenMarkUnreadable(t *testing.T) {
	name := "coi-mark-unreadable-1"
	logPath := fakeLimitsIncusCases(t, name, "", "STOPPED",
		`  *"config get "*) echo "Error: The incus daemon doesn't appear to be started (socket path: /x)" >&2; exit 1 ;;
`)
	dir := filepath.Dir(logPath)
	for path, content := range map[string]string{
		filepath.Join(dir, "home", ".codex", "config.toml"): "x",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sessionsDir := t.TempDir()
	fake := &fakeNetworkManager{}
	var lines []string
	if err := Cleanup(CleanupOptions{
		ContainerName:  name,
		SessionID:      "s1",
		Persistent:     false,
		SaveSession:    true,
		SessionsDir:    sessionsDir,
		Tool:           tool.NewCodex(),
		NetworkManager: fake,
		Logger:         func(msg string) { lines = append(lines, msg) },
	}); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "delete ") {
		t.Errorf("container deleted on an unreadable mark; calls:\n%s", b)
	}
	if fake.teardownCalls != 0 {
		t.Errorf("network torn down %d times for a kept container", fake.teardownCalls)
	}
	logs := strings.Join(lines, "\n")
	if !strings.Contains(logs, "cannot read the persistent mark of container "+name) ||
		!strings.Contains(logs, "keeping the container") {
		t.Errorf("want a warning naming the container; log:\n%s", logs)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "s1", "metadata.json")); err != nil {
		t.Errorf("session save was skipped: %v", err)
	}
}

// A persistent container kept running is stopped with coi container stop,
// not coi shutdown or coi kill: both delete it.
func TestCleanup_KeptRunningPersistentNamesContainerStop(t *testing.T) {
	name := "coi-persist-running-1"
	fakeLimitsIncusCases(t, name, "", "RUNNING", `  *" exec "*) echo `+guestStateNoSystemd+` ;;
`)
	var lines []string
	err := Cleanup(CleanupOptions{
		ContainerName: name,
		Persistent:    true,
		Logger:        func(msg string) { lines = append(lines, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	logs := strings.Join(lines, "\n")
	want := "use 'coi attach' to reconnect, 'coi container stop " + name + "' to stop, or 'coi container stop --force " + name + "' to force stop"
	if !strings.Contains(logs, want) || strings.Contains(logs, "coi shutdown") || strings.Contains(logs, "coi kill") {
		t.Errorf("want the kept running message naming coi container stop; log:\n%s", logs)
	}
}
