package flock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TryLock creates the lock file 0600, reports ErrBusy to a second attempt
// while it is held, and hands the lock over once the holder closes it.
func TestTryLockBusyThenRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.lock")
	f, err := TryLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if info, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0o600 {
		t.Errorf("lock file mode %v, want 0600", info.Mode().Perm())
	}
	if _, err := TryLock(path); !errors.Is(err, ErrBusy) {
		t.Errorf("second TryLock: got %v, want ErrBusy", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f2, err := TryLock(path)
	if err != nil {
		t.Fatalf("TryLock after release: %v", err)
	}
	f2.Close()
}
