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

// TryLock opens path (created 0600 if missing) and takes an exclusive
// advisory flock on it without waiting. It returns ErrBusy (wrapped) when
// another process holds the lock. Close the returned file to release the
// lock.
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
	return f, nil
}
