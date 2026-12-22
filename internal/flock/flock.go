// Package flock provides the advisory file locks coi uses to coordinate
// processes on one host. A lock is held for the life of the opened file: the
// kernel drops it when the holder closes the file or exits, so a killed
// process never strands a lock.
package flock

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ErrBusy reports that another process holds the lock.
var ErrBusy = errors.New("lock held by another process")

// tryLockRecheckHook runs between taking the flock and re-checking that the
// path still names the locked inode. A seam for the replace-race tests
// (flock_test.go); nil in production.
var tryLockRecheckHook func(path string)

// TryLock opens path (created 0600 if missing) and takes an exclusive
// advisory flock on it without waiting. It returns ErrBusy (wrapped) when
// another process holds the lock, or when path was unlinked and replaced
// between the open and the lock: the flock then guards an orphaned inode
// while new takers lock the fresh file, so two holders would run at once.
// A caller waiting on ErrBusy retries and locks the file the path names
// now. Close the returned file to release the lock.
func TryLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: callers build the path under ~/.coi
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", ErrBusy, path)
		}
		return nil, err
	}
	if tryLockRecheckHook != nil {
		tryLockRecheckHook(path)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	cur, err := os.Stat(path)
	switch {
	case err != nil && !os.IsNotExist(err):
		_ = f.Close()
		return nil, err
	case err != nil || !os.SameFile(info, cur):
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s was replaced", ErrBusy, path)
	}
	return f, nil
}
