package session

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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

// While another holder has the container's cleanup lock, Cleanup waits for
// it; when the holder does not finish within cleanupLockTimeout, Cleanup logs
// that and runs its path without the lock — the holder may be another
// Cleanup, and yielding would silently lose this session.
func TestCleanup_WaitsThenProceedsWithoutLock(t *testing.T) {
	useTempLaunchLocks(t)
	prev := cleanupLockTimeout
	t.Cleanup(func() { cleanupLockTimeout = prev })
	cleanupLockTimeout = 300 * time.Millisecond
	name := "coi-wait-1"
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
	if joined := strings.Join(lines, "\n"); !strings.Contains(joined, "continuing without the lock") {
		t.Errorf("an expired wait must be logged:\n%s", joined)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "delete ") {
		t.Errorf("Cleanup must run its path after the wait; calls:\n%s", b)
	}
}

// When the holder releases within cleanupLockTimeout, Cleanup takes the lock
// and runs its path holding it.
func TestCleanup_WaitsForHolderToRelease(t *testing.T) {
	useTempLaunchLocks(t)
	prev := cleanupLockTimeout
	t.Cleanup(func() { cleanupLockTimeout = prev })
	cleanupLockTimeout = 10 * time.Second
	name := "coi-wait2-1"
	logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
	writeCodexHome(t, filepath.Dir(logPath))
	cl, err := tryCleanupLock(name)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		cl.Close()
	}()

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
	if joined := strings.Join(lines, "\n"); strings.Contains(joined, "without the lock") {
		t.Errorf("Cleanup must take the lock once the holder releases:\n%s", joined)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "delete ") {
		t.Errorf("Cleanup must run its path after taking the lock; calls:\n%s", b)
	}
}

// Two coi processes attached to one container end together, so both run
// Cleanup. The first blocks in its delete while the second runs, holding
// the cleanup lock: the second waits, times out, and saves its own session
// — the base behaviour that yielding to "the sweep" broke.
func TestCleanup_TwoCleanupsBothSave(t *testing.T) {
	useTempLaunchLocks(t)
	prev := cleanupLockTimeout
	t.Cleanup(func() { cleanupLockTimeout = prev })
	cleanupLockTimeout = 500 * time.Millisecond
	name := "coi-twocl-1"
	cases := `  *" delete "*) if mkdir $d/first 2>/dev/null; then while [ ! -f $d/bdone ]; do sleep 0.05; done; fi ;;
`
	logPath := fakeLimitsIncusCases(t, name, "", "STOPPED", cases)
	d := filepath.Dir(logPath)
	writeCodexHome(t, d)
	dirA, dirB := t.TempDir(), t.TempDir()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = Cleanup(CleanupOptions{
			ContainerName: name, SessionID: "sA", SaveSession: true, SessionsDir: dirA,
			Tool: tool.NewCodex(), Logger: func(string) {},
		})
	}()
	// Wait until A reached its delete, so it holds the lock while B runs.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(logPath)
		if strings.Contains(string(b), "delete ") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := Cleanup(CleanupOptions{
		ContainerName: name, SessionID: "sB", SaveSession: true, SessionsDir: dirB,
		Tool: tool.NewCodex(), Logger: func(string) {},
	}); err != nil {
		t.Fatalf("Cleanup B: %v", err)
	}
	_ = os.WriteFile(filepath.Join(d, "bdone"), nil, 0o644)
	wg.Wait()
	if _, err := os.Stat(filepath.Join(dirB, "sB", ".codex")); err != nil {
		t.Errorf("the second Cleanup must save its own session: %v", err)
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
