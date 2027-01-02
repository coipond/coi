package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
// one restart (for any name: `coi clean` takes the same locks plus the
// publish lock before deleting a stopped container, so the restart also
// keeps clean off a container it briefly stopped): a container whose lock
// is held is being saved, deleted or
// started by someone else and the sweep skips it. It is per container, so it
// never waits behind another container's work. Only Cleanup and the address
// wait ever wait for the lock, and the address wait polls while holding no
// lock of its own: the sweep, a start retry and `coi clean` TryLock it
// without waiting, so a waiting Cleanup cannot deadlock against them.

// Publish lock.
//
// `coi image publish` stops a running container and then reads its rootfs
// into an image, which takes as long as the rootfs is large. That stop ends
// the session that owned the container, and the session's Cleanup deletes the
// stopped container as soon as it has saved — while the publish is still
// reading it, so the publish fails and the container is gone with no image.
// The publish therefore holds a per-container publish lock for its whole run,
// from before the stop to after its own delete. A Cleanup takes the same lock
// just before it deletes a stopped container: busy means a publish (or a
// `coi clean` or address sweep, which take it through TryLockForDelete) is
// working on that container, so the Cleanup leaves it to that operation. It
// is a try-lock that never waits, so it cannot deadlock against the cleanup
// lock a Cleanup already holds: the publish takes only this lock and waits for
// none. The kernel drops it when the publish exits, so a killed publish keeps
// nothing forever.

// cleanupLockTimeout bounds how long Cleanup waits for a held cleanup lock.
// Its legitimate holders are a sweep and another Cleanup (each saves and
// deletes one container), `coi clean` (deletes one), a start retry of a slot
// name (100 s of waits plus its start attempts and the sweeps it runs under
// the lock), and the address wait across its one restart. A Cleanup's or a
// sweep's save can run for many minutes when it keeps making progress, and
// a sweep grows with what it finds — a start retry runs sweeps under its own
// lock — so no hold has a fixed upper bound: a holder past this bound is not
// necessarily stuck. On expiry Cleanup therefore saves its session and
// leaves the container to the holder instead of racing it; the bound only
// keeps the session end from hanging behind a stuck holder. A seam so tests
// shorten it.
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

// publishLockFile is the path of the publish lock for a container, beside the
// cleanup lock so one temp dir redirects both in tests. `incus publish` also
// accepts <container>/<snapshot>; a snapshot lives in its container, so the
// lock guards the container part: deleting that container would delete the
// snapshot mid-publish. Cutting at the first slash also keeps the lock file
// one name inside the lock dir whatever the caller passed.
func publishLockFile(containerName string) (string, error) {
	dir, err := launchLocksDir()
	if err != nil {
		return "", err
	}
	if i := strings.IndexByte(containerName, '/'); i >= 0 {
		containerName = containerName[:i]
	}
	return filepath.Join(dir, containerName+".publish.lock"), nil
}

// tryLockFile creates the lock dir and takes an exclusive flock on path
// without waiting, returning ErrBusy when another holder has it. The caller
// closes the file to release it.
func tryLockFile(path string) (*os.File, error) {
	dir, err := launchLocksDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return flock.TryLock(path)
}

// tryCleanupLock takes a container's cleanup lock without waiting, returning
// ErrBusy when another holder has it. The caller closes the file to release
// it.
func tryCleanupLock(containerName string) (*os.File, error) {
	path, err := cleanupLockFile(containerName)
	if err != nil {
		return nil, err
	}
	return tryLockFile(path)
}

// tryPublishLock takes a container's publish lock without waiting, returning
// ErrBusy when another holder has it. The caller closes the file to release
// it.
func tryPublishLock(containerName string) (*os.File, error) {
	path, err := publishLockFile(containerName)
	if err != nil {
		return nil, err
	}
	return tryLockFile(path)
}

// waitCleanupLock takes a container's cleanup lock, waiting up to
// cleanupLockTimeout for a holder to release it. When the wait expires it
// returns the ErrBusy as-is: a legitimate holder (a start retry) can outlast
// the bound, and hanging the session end behind it is worse than yielding;
// the caller decides what may still run without the lock (see Cleanup).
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

// acquireCleanupLock waits for the cleanup lock a Cleanup holds across its
// save and delete, for slot names only: for any other name it would guard
// against no sweep and leave a stray lock file behind (see the package
// comment). Do not guess who holds it: wait a bound for the holder. The
// sweep, a start retry and `coi clean` only TryLock, so this wait cannot
// deadlock against them. It returns release, safe to call once in every
// case, and timedOut, true when the wait expired with the lock held: the
// caller then saves what it can but must not stop or delete the container.
// A lock error that is not busy warns and proceeds: no waiting fixes it.
func acquireCleanupLock(containerName string, logger func(string)) (release func(), timedOut bool) {
	if _, _, err := ParseContainerName(containerName); err != nil {
		return func() {}, false
	}
	lock, err := waitCleanupLock(containerName)
	switch {
	case err == nil:
		return func() { _ = lock.Close() }, false
	case errors.Is(err, flock.ErrBusy):
		return func() {}, true
	default:
		logger(fmt.Sprintf("Warning: could not take the cleanup lock for %s: %v", containerName, err))
		return func() {}, false
	}
}

// TryLockForPublish takes, without waiting, a container's publish lock: the
// lock `coi image publish` holds for its whole run and a session Cleanup
// takes just before it deletes a stopped container. While it is held a
// publish is reading the container's rootfs into an image, so neither a
// Cleanup nor `coi clean` nor the address sweep may delete it. It returns an
// error wrapping flock.ErrBusy when a holder has it; release frees it and is
// safe to call once.
func TryLockForPublish(containerName string) (release func(), err error) {
	lock, err := tryPublishLock(containerName)
	if err != nil {
		return nil, err
	}
	return func() { _ = lock.Close() }, nil
}

// TryLockForDelete takes, without waiting, the locks a launch, a session
// Cleanup, a publish, the address sweep and `coi clean` hold around a
// container: the launch lock of its identity (for a slot-named container),
// its cleanup lock and its publish lock. For a slot name, while all three are
// held no coi launch can pick, create or restart the container, no Cleanup is
// saving it and no publish is reading it, so a caller that re-checks the
// container under them sees what it deletes; for any other name they exclude
// the other holders of this helper — the address-wait restart and `coi clean`
// take them for every name. It returns an error wrapping flock.ErrBusy when
// any lock is held; release frees them and is safe to call once.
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
	publish, err := tryPublishLock(containerName)
	if err != nil {
		_ = cleanup.Close()
		if launch != nil {
			_ = launch.Close()
		}
		return nil, err
	}
	return func() {
		_ = publish.Close()
		_ = cleanup.Close()
		if launch != nil {
			_ = launch.Close()
		}
	}, nil
}
