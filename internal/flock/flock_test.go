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

// A lock file unlinked and recreated between the flock and the re-check is
// reported busy: the flock guarded an orphaned inode, and the file the path
// names now belongs to whoever replaced it. Without the re-check TryLock
// would hand out the orphaned inode while the next taker locked the fresh
// file — two holders at once.
func TestTryLockReplacedFileIsBusy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.lock")
	f, err := TryLock(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	tryLockRecheckHook = func(p string) {
		_ = os.Remove(p)
		if nf, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
			nf.Close()
		}
	}
	t.Cleanup(func() { tryLockRecheckHook = nil })
	if _, err := TryLock(path); !errors.Is(err, ErrBusy) {
		t.Fatalf("TryLock over a replaced lock file: got %v, want ErrBusy", err)
	}
	tryLockRecheckHook = nil
	f2, err := TryLock(path)
	if err != nil {
		t.Fatalf("TryLock on the replacement file: %v", err)
	}
	f2.Close()
}

// A lock file unlinked (not recreated) between the flock and the re-check is
// reported busy too: a taker holding that orphaned inode would not exclude
// the takers that recreate the path and lock the new file.
func TestTryLockUnlinkedFileIsBusy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.lock")
	tryLockRecheckHook = func(p string) { _ = os.Remove(p) }
	t.Cleanup(func() { tryLockRecheckHook = nil })
	if _, err := TryLock(path); !errors.Is(err, ErrBusy) {
		t.Fatalf("TryLock over an unlinked lock file: got %v, want ErrBusy", err)
	}
	tryLockRecheckHook = nil
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the failed TryLock left a file behind: %v", err)
	}
}
