package session

import (
	"os"
	"path/filepath"

	"github.com/coipond/coi/internal/flock"
)

// Cleanup lock.
//
// A stopped non-persistent container can hold the only copy of a session's
// last turns while its Cleanup saves that data. The address-retry sweep frees
// stale containers' addresses by deleting them, so it must not delete one that
// a Cleanup is saving right now. The cleanup lock is taken for the whole of
// Cleanup and, next to the launch lock, by the sweep around each delete: a
// container whose lock is held is being saved or deleted by someone else and
// is skipped. It is per container, so it never waits behind another
// container's cleanup.

// cleanupLockFile is the path of the cleanup lock for a container, beside the
// launch locks so one temp dir redirects both in tests.
func cleanupLockFile(containerName string) (string, error) {
	dir, err := launchLocksDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, containerName+".cleanup.lock"), nil
}

// tryCleanupLock takes a container's cleanup lock without waiting, returning
// ErrBusy when another Cleanup or sweep holds it. The caller closes the file
// to release it.
func tryCleanupLock(containerName string) (*os.File, error) {
	dir, err := launchLocksDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path, err := cleanupLockFile(containerName)
	if err != nil {
		return nil, err
	}
	return flock.TryLock(path)
}
