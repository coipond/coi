package session

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coipond/coi/internal/logger"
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

// While another holder has the slot container's cleanup lock, Cleanup waits
// for it; when the holder does not finish within cleanupLockTimeout, Cleanup
// saves its own session but leaves the container to its holder: no state
// decision, no stop, no delete, no teardown, and the session log closes.
// The holder may be a start retry — its waits alone total 100 s, past the
// bound, and its container is stopped between attempts, so deleting it would
// delete the container the retry is about to start — or another Cleanup, and
// skipping the save would silently lose this session.
func TestCleanup_WaitsThenLeavesContainerAlone(t *testing.T) {
	for _, tc := range []struct{ status, name string }{
		{"STOPPED", "coi-aaaaaaaa-1"},
		{"RUNNING", "coi-99999999-1"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			useTempLaunchLocks(t)
			prev := cleanupLockTimeout
			t.Cleanup(func() { cleanupLockTimeout = prev })
			cleanupLockTimeout = 300 * time.Millisecond
			logPath := fakeLimitsIncusStatus(t, tc.name, "", tc.status)
			writeCodexHome(t, filepath.Dir(logPath))
			cl, err := tryCleanupLock(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()

			sessionsDir := t.TempDir()
			net := &fakeNetworkManager{}
			var logged []string
			sessLog := logger.NewFunc(func(s string) { logged = append(logged, s) }, func(string) {})
			var lines []string
			if err := Cleanup(CleanupOptions{
				ContainerName:  tc.name,
				SessionID:      "s1",
				SaveSession:    true,
				SessionsDir:    sessionsDir,
				Tool:           tool.NewCodex(),
				NetworkManager: net,
				SessionLogger:  sessLog,
				Logger:         func(m string) { lines = append(lines, m) },
			}); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			if joined := strings.Join(lines, "\n"); !strings.Contains(joined, "leaving the container untouched") {
				t.Errorf("an expired wait must be logged:\n%s", joined)
			}
			if _, err := os.Stat(filepath.Join(sessionsDir, "s1", ".codex")); err != nil {
				t.Errorf("the save must still run: %v", err)
			}
			b, _ := os.ReadFile(logPath)
			for _, verb := range []string{"delete", "stop"} {
				if strings.Contains(string(b), verb+" ") {
					t.Errorf("Cleanup must not %s a container its holder still owns; calls:\n%s", verb, b)
				}
			}
			if net.teardownCalls != 0 {
				t.Errorf("Cleanup must not tear down the network of a container its holder still owns")
			}
			sessLog.Println("after-cleanup")
			for _, l := range logged {
				if strings.Contains(l, "after-cleanup") {
					t.Error("the session logger must be closed once Cleanup leaves the container")
				}
			}
		})
	}
}

// A cleanup lock that cannot be opened for a reason other than busy (a
// directory at the lock path) warns and runs the normal path: no waiting
// fixes such an error, so the container is still saved and deleted.
func TestCleanup_LockUnopenableRunsNormalPath(t *testing.T) {
	useTempLaunchLocks(t)
	name := "coi-88888888-1"
	logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
	writeCodexHome(t, filepath.Dir(logPath))
	lockPath, err := cleanupLockFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lockPath, 0o700); err != nil {
		t.Fatal(err)
	}

	var lines []string
	sessionsDir := t.TempDir()
	if err := Cleanup(CleanupOptions{
		ContainerName: name,
		SessionID:     "s1",
		SaveSession:   true,
		SessionsDir:   sessionsDir,
		Tool:          tool.NewCodex(),
		Logger:        func(m string) { lines = append(lines, m) },
	}); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if joined := strings.Join(lines, "\n"); !strings.Contains(joined, "could not take the cleanup lock") {
		t.Errorf("an unopenable lock must warn:\n%s", joined)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "s1", ".codex")); err != nil {
		t.Errorf("the save must still run: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "delete ") {
		t.Errorf("a lock error that is not busy must run the normal path; calls:\n%s", b)
	}
}

// When the wait expires and the container is already gone (its holder
// deleted it), Cleanup runs the normal already-removed path: its network
// teardown backstop must still run.
func TestCleanup_WaitsExpiredContainerAlreadyGone(t *testing.T) {
	useTempLaunchLocks(t)
	prev := cleanupLockTimeout
	t.Cleanup(func() { cleanupLockTimeout = prev })
	cleanupLockTimeout = 300 * time.Millisecond
	name := "coi-ffffffff-1"
	fakeLimitsIncusStatus(t, name, "", "") // lists nothing: Exists is false
	cl, err := tryCleanupLock(name)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	net := &fakeNetworkManager{}
	var lines []string
	if err := Cleanup(CleanupOptions{
		ContainerName:  name,
		NetworkManager: net,
		Logger:         func(m string) { lines = append(lines, m) },
	}); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "leaving the container untouched") {
		t.Errorf("a gone container must take the already-removed path, not the leave-alone one:\n%s", joined)
	}
	if net.teardownCalls != 1 {
		t.Errorf("the already-removed teardown backstop must run; lines:\n%s", joined)
	}
}

// When the holder releases within cleanupLockTimeout, Cleanup takes the lock
// and runs its path holding it.
func TestCleanup_WaitsForHolderToRelease(t *testing.T) {
	useTempLaunchLocks(t)
	prev := cleanupLockTimeout
	t.Cleanup(func() { cleanupLockTimeout = prev })
	cleanupLockTimeout = 10 * time.Second
	name := "coi-bbbbbbbb-1"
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
	if joined := strings.Join(lines, "\n"); strings.Contains(joined, "leaving the container untouched") {
		t.Errorf("Cleanup must take the lock once the holder releases:\n%s", joined)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "delete ") {
		t.Errorf("Cleanup must run its path after taking the lock; calls:\n%s", b)
	}
}

// Two coi processes attached to one slot container end together, so both run
// Cleanup. The first blocks in its delete while the second runs, holding
// the cleanup lock: the second waits, times out, and saves its own session
// — the base behaviour that yielding to "the sweep" broke.
func TestCleanup_TwoCleanupsBothSave(t *testing.T) {
	useTempLaunchLocks(t)
	prev := cleanupLockTimeout
	t.Cleanup(func() { cleanupLockTimeout = prev })
	cleanupLockTimeout = 500 * time.Millisecond
	name := "coi-cccccccc-1"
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

// Cleanup holds a slot container's cleanup lock across the delete, so the
// sweep cannot delete the same container mid-save; the lock is free once it
// returns.
func TestCleanup_HoldsCleanupLock(t *testing.T) {
	useTempLaunchLocks(t)
	name := "coi-dddddddd-1"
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

// A non-slot name gets no cleanup lock: the sweep only ever handles slot
// names, and the accepted cost is that `coi clean` can delete a non-slot
// container during its save (Cleanup then reports the loss). A lock for any
// other name would only linger until coi clean. Cleanup still saves and
// deletes.
func TestCleanup_NoCleanupLockForNonSlotName(t *testing.T) {
	useTempLaunchLocks(t)
	name := "mybox"
	logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
	writeCodexHome(t, filepath.Dir(logPath))
	lockPath, err := cleanupLockFile(name)
	if err != nil {
		t.Fatal(err)
	}
	sessionsDir := t.TempDir()
	if err := Cleanup(CleanupOptions{
		ContainerName: name,
		SessionID:     "s1",
		SaveSession:   true,
		SessionsDir:   sessionsDir,
		Tool:          tool.NewCodex(),
		Logger:        func(string) {},
	}); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Errorf("Cleanup of a non-slot name must not create %s: %v", lockPath, err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "s1", ".codex")); err != nil {
		t.Errorf("Cleanup must still save the session without the lock: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "delete ") {
		t.Errorf("Cleanup must run its path without the lock; calls:\n%s", b)
	}
}
