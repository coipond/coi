package session

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/coipond/coi/internal/flock"
)

// Cleanup lock.
//
// A stopped non-persistent container can hold the only copy of a session's
// last turns while its Cleanup saves that data. The address-retry sweep frees
// stale containers' addresses by deleting them, so it must not delete one that
// a Cleanup is saving right now, and a start that retries on a full address
// pool must not have its target deleted between attempts. The sweep only ever
// handles slot names, so Cleanup and the start retry take the lock only for
// them: for any other name it would guard against no sweep and leave a lock
// file behind for a container no sweep can touch. The accepted cost: `coi
// clean` can delete a non-slot container during its save. The lock is held
// for the whole of such a Cleanup and such a retry, and, next to the launch
// lock, by the sweep around each delete and by the address wait across its
// one restart (for any name: `coi clean` takes the same pair before deleting
// a stopped container, so the restart also keeps clean off a container it
// briefly stopped): a container whose lock is held is being saved, deleted or
// started by someone else and the sweep skips it. It is per container, so it
// never waits behind another container's work. Only Cleanup and the address
// wait ever wait for the lock, and the address wait polls while holding no
// lock of its own: the sweep and a start retry TryLock it without waiting, so
// a waiting Cleanup cannot deadlock against them.

// cleanupLockTimeout bounds how long Cleanup waits for a held cleanup lock. Its
// legitimate holders - a sweep or another Cleanup - save and delete one
// container: seconds, tens at worst for a big session. A holder past this
// bound is stuck, and waiting longer would hang the session end for no gain.
// A seam so tests shorten it.
var cleanupLockTimeout = 60 * time.Second

// cleanupLockPoll is how often waitCleanupLock re-tries a held lock.
const cleanupLockPoll = 250 * time.Millisecond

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
// ErrBusy when another holder has it. The caller closes the file to release
// it.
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

// waitCleanupLock takes a container's cleanup lock, waiting up to
// cleanupLockTimeout for a holder to release it. When the wait expires it
// returns the ErrBusy as-is: the caller then runs its path without the lock,
// because hanging the session end behind a stuck holder is worse than the
// small race that allows.
func waitCleanupLock(containerName string) (*os.File, error) {
	deadline := time.Now().Add(cleanupLockTimeout)
	for {
		lock, err := tryCleanupLock(containerName)
		if err == nil || !errors.Is(err, flock.ErrBusy) || !time.Now().Before(deadline) {
			return lock, err
		}
		time.Sleep(cleanupLockPoll)
	}
}

// TryLockForDelete takes, without waiting, the locks a launch, a session
// Cleanup, the address sweep and `coi clean` hold around a container: the
// launch lock of its identity (for a slot-named container) and its cleanup
// lock. For a slot name, while both are held no coi launch can pick, create
// or restart the container and no Cleanup is saving it, so a caller that
// re-checks the container under them sees what it deletes; for any other name
// they exclude the other holders of this helper — the address-wait restart
// and `coi clean` take them for every name. It returns an error wrapping
// flock.ErrBusy when either lock is held; release frees both and is safe to
// call once.
func TryLockForDelete(containerName string) (release func(), err error) {
	var launch *os.File
	if hash, _, perr := ParseContainerName(containerName); perr == nil {
		dir, err := launchLocksDir()
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		path, err := launchLockFile(GetContainerPrefix() + hash)
		if err != nil {
			return nil, err
		}
		if launch, err = flock.TryLock(path); err != nil {
			return nil, err
		}
	}
	cleanup, err := tryCleanupLock(containerName)
	if err != nil {
		if launch != nil {
			_ = launch.Close()
		}
		return nil, err
	}
	return func() {
		_ = cleanup.Close()
		if launch != nil {
			_ = launch.Close()
		}
	}, nil
}
