package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/tool"
)

// writeCodexHome seeds the fake's pull source so a session save has content.
func writeCodexHome(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "home", ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "home", ".codex", "config.toml"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// While the sweep holds a container's cleanup lock, Cleanup yields: it neither
// saves nor deletes, leaving the sweep's save as the session's copy.
func TestCleanup_YieldsWhileCleanupLockHeld(t *testing.T) {
	useTempLaunchLocks(t)
	name := "coi-yield-1"
	logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
	writeCodexHome(t, filepath.Dir(logPath))
	cl, err := tryCleanupLock(name)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	var lines []string
	if err := Cleanup(CleanupOptions{
		ContainerName: name,
		SessionID:     "s1",
		SaveSession:   true,
		SessionsDir:   t.TempDir(),
		Tool:          tool.NewCodex(),
		Logger:        func(m string) { lines = append(lines, m) },
	}); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "delete ") || strings.Contains(string(b), "coi-tar-pull") {
		t.Errorf("a held cleanup lock must stop Cleanup from saving or deleting; calls:\n%s", b)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "saving and removing stopped container "+name) {
		t.Errorf("Cleanup must log that it yields to the sweep:\n%s", strings.Join(lines, "\n"))
	}
}

// Cleanup holds the container's cleanup lock across the delete, so the sweep
// cannot delete the same container mid-save; the lock is free once it returns.
func TestCleanup_HoldsCleanupLock(t *testing.T) {
	useTempLaunchLocks(t)
	name := "coi-held-1"
	lockPath, err := cleanupLockFile(name)
	if err != nil {
		t.Fatal(err)
	}
	cases := `  *" delete "*) flock -n ` + lockPath + ` true && echo FREE > $d/lockstate || echo HELD > $d/lockstate ;;
`
	logPath := fakeLimitsIncusCases(t, name, "", "STOPPED", cases)
	writeCodexHome(t, filepath.Dir(logPath))

	if err := Cleanup(CleanupOptions{
		ContainerName: name,
		SessionID:     "s1",
		SaveSession:   true,
		SessionsDir:   t.TempDir(),
		Tool:          tool.NewCodex(),
		Logger:        func(string) {},
	}); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	state, err := os.ReadFile(filepath.Join(filepath.Dir(logPath), "lockstate"))
	if err != nil {
		t.Fatalf("the delete case did not run (container not deleted?): %v", err)
	}
	if strings.TrimSpace(string(state)) != "HELD" {
		t.Errorf("cleanup lock during delete = %q, want HELD", strings.TrimSpace(string(state)))
	}
	if cf, err := tryCleanupLock(name); err != nil {
		t.Errorf("cleanup lock still held after Cleanup returned: %v", err)
	} else {
		cf.Close()
	}
}
