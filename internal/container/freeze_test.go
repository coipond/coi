package container

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/flock"
)

func TestFreeze(t *testing.T) {
	tests := []struct {
		name, body  string
		wantAlready bool
		wantErr     string
	}{
		{name: "running", body: "exit 0"},
		{name: "already frozen", body: `echo "Error: The container is already frozen" >&2; exit 1`, wantAlready: true},
		{name: "refused", body: `echo "Error: The instance isn't running" >&2; exit 1`, wantErr: "exit status 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeIncusScript(t, tt.body)
			already, err := Freeze(t.Context(), "c1")
			if already != tt.wantAlready || (err == nil) != (tt.wantErr == "") {
				t.Errorf("Freeze() = %v, %v, want %v and error %q", already, err, tt.wantAlready, tt.wantErr)
			}
			if b, _ := os.ReadFile(log); !strings.HasSuffix(string(b), "pause c1\n") {
				t.Errorf("calls = %q, want one pause", b)
			}
		})
	}
}

// Unfreeze uses the state API: `incus start` would start a stopped container.
func TestUnfreeze(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	if err := Unfreeze("c1"); err != nil {
		t.Fatal(err)
	}
	want := `query -X PUT --wait --data {"action":"unfreeze"} /1.0/instances/c1/state?project=` + IncusProject + "\n"
	if b, _ := os.ReadFile(log); string(b) != want {
		t.Errorf("calls = %q, want %q", b, want)
	}

	fakeIncusScript(t, `echo "Error: The container isn't running" >&2; exit 1`)
	if err := Unfreeze("c1"); err == nil {
		t.Error("Unfreeze() = nil on a stopped container")
	}
}

func TestLockFreeze(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prev := freezeLockWait
	t.Cleanup(func() { freezeLockWait = prev })
	freezeLockWait = 10 * time.Second
	path := filepath.Join(os.Getenv("HOME"), ".coi", "run", "c1.freeze.lock")

	release := LockFreeze(t.Context(), "c1")
	if _, err := flock.TryLock(path); err == nil {
		t.Fatal("the lock is free while it is held")
	}
	LockFreeze(t.Context(), "c2")() // another container's lock is free

	got := make(chan func(), 1)
	go func() { got <- LockFreeze(t.Context(), "c1") }()
	select {
	case <-got:
		t.Fatal("a second holder got the lock")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	release = <-got
	defer release()

	// A lock that cannot be taken at all does not make the caller wait.
	if err := os.Mkdir(filepath.Join(filepath.Dir(path), "c3.freeze.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	LockFreeze(t.Context(), "c3")()
	if d := time.Since(start); d > freezeLockWait/2 {
		t.Errorf("waited %s for a lock that cannot be opened", d)
	}

	// A lock held for longer than the wait does not stop the caller.
	freezeLockWait = 20 * time.Millisecond
	LockFreeze(t.Context(), "c1")()
}

// While the lock's holder keeps the container frozen, everyone else waits.
func TestLockFreeze_WaitsWhileTheContainerIsFrozen(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prev := freezeLockWait
	t.Cleanup(func() { freezeLockWait = prev })
	freezeLockWait = 20 * time.Millisecond
	fakeIncusScript(t, `case "$*" in *list*) echo "c1,FROZEN" ;; esac`)

	release := LockFreeze(t.Context(), "c1")
	got := make(chan func(), 1)
	go func() { got <- LockFreeze(t.Context(), "c1") }()
	select {
	case <-got:
		t.Fatal("went on although the holder keeps the container frozen")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	(<-got)()

	release = LockFreeze(t.Context(), "c1")
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	LockFreeze(ctx, "c1")() // must return at the end of ctx
}

// Every stop waits until a change that froze the container is over.
func TestStops_WaitForTheFreezeLock(t *testing.T) {
	for name, stop := range map[string]func() error{
		"graceful":       func() error { return NewManager("c1").Stop(false) },
		"forced":         func() error { return NewManager("c1").Stop(true) },
		"delete":         func() error { return NewManager("c1").Delete(true) },
		"restart":        func() error { return RestartContainer("c1") },
		"quiet graceful": func() error { _, err := StopContainerQuiet(t.Context(), "c1", false); return err },
		"quiet forced":   func() error { _, err := StopContainerQuiet(t.Context(), "c1", true); return err },
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := filepath.Join(t.TempDir(), "calls")
			fakeIncusScript(t, `echo "$*" >> `+logPath)
			release := LockFreeze(t.Context(), "c1")
			done := make(chan error, 1)
			go func() { done <- stop() }()
			time.Sleep(100 * time.Millisecond)
			if b, _ := os.ReadFile(logPath); len(b) != 0 {
				t.Errorf("calls while the lock was held: %s", b)
			}
			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "c1") {
				t.Errorf("calls = %q, want the stop", b)
			}
		})
	}
}

func TestLockFreezeForStop(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prevLock, prevStop := freezeLockWait, stopLockWait
	t.Cleanup(func() { freezeLockWait, stopLockWait = prevLock, prevStop })
	fakeIncusScript(t, `case "$*" in *list*) echo "c1,FROZEN" ;; esac`)
	path := filepath.Join(os.Getenv("HOME"), ".coi", "run", "c1.freeze.lock")

	LockFreezeForStop(t.Context(), "c1", true)()
	if _, err := os.Stat(path); err == nil {
		t.Error("a forced stop made a lock file for a container that never had one")
	}
	release := LockFreezeForStop(t.Context(), "c1", false)
	defer release()
	if _, err := flock.TryLock(path); err == nil {
		t.Error("a graceful stop does not hold the lock")
	}
	freezeLockWait, stopLockWait = 10*time.Millisecond, 50*time.Millisecond
	LockFreezeForStop(context.Background(), "c1", true)() // must not wait forever
}
