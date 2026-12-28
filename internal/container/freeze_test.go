package container

import (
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
