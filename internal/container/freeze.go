package container

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coipond/coi/internal/flock"
)

// freezeLockWait is how long LockFreeze waits for another holder before it
// asks whether the container is frozen, and then asks again.
var freezeLockWait = 5 * time.Second

// stopLockWait bounds how long a stop waits for the freeze lock.
var stopLockWait = time.Minute

// freezeLockPoll is how often LockFreeze retries a held lock.
const freezeLockPoll = 5 * time.Millisecond

// LockFreeze takes the container's freeze lock and returns its release. It
// serializes everything in coi that freezes, unfreezes or stops a container,
// across processes: a holder that freezes it only for a moment would
// otherwise undo a freeze that was asked for meanwhile and skipped as
// "already frozen", and Incus never resumes a container that got a stop while
// it was frozen.
//
// A holder can keep the container frozen for longer than freezeLockWait (a
// slow device update). The caller then waits on: nothing runs meanwhile, and
// going on would lose its freeze. When the container is not frozen, or ctx
// ends, the caller goes on without the lock: a freeze must not fail because
// of it.
func LockFreeze(ctx context.Context, containerName string) (release func()) {
	path, err := freezeLockPath(containerName)
	if err != nil {
		return func() {}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return func() {}
	}
	askAt := time.Now().Add(freezeLockWait)
	for {
		f, err := flock.TryLock(path)
		if err == nil {
			return func() { _ = f.Close() }
		}
		if !errors.Is(err, flock.ErrBusy) {
			return func() {}
		}
		select {
		case <-ctx.Done():
			return func() {}
		case <-time.After(freezeLockPoll):
		}
		if time.Now().After(askAt) {
			status, listed, err := ListedStatusContext(ctx, containerName)
			if err != nil || !listed || !StatusIsFrozen(status) {
				return func() {}
			}
			askAt = time.Now().Add(freezeLockWait)
		}
	}
}

// LockFreezeForStop is LockFreeze for a stop or delete. It waits at most
// stopLockWait, so a stuck holder cannot keep a container alive. A forced one
// takes no lock that nobody ever took: it also works on a frozen container,
// and containers that are never frozen (image builds, probes) get no file.
func LockFreezeForStop(ctx context.Context, containerName string, force bool) (release func()) {
	if force {
		path, err := freezeLockPath(containerName)
		if err != nil {
			return func() {}
		}
		if _, err := os.Stat(path); err != nil {
			return func() {}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, stopLockWait)
	defer cancel()
	return LockFreeze(ctx, containerName)
}

// freezeLockPath returns the file of the container's freeze lock.
func freezeLockPath(containerName string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".coi", "run", containerName+".freeze.lock"), nil
}

// Freeze pauses the running container. already reports that it was frozen
// before, by someone else.
func Freeze(ctx context.Context, containerName string) (already bool, err error) {
	// The error text goes to stderr, which only this variant returns.
	output, err := IncusOutputWithStderrContext(ctx, "pause", containerName)
	if err == nil {
		return false, nil
	}
	text := err.Error() + " " + output
	if strings.Contains(text, "already frozen") || strings.Contains(text, "already paused") {
		return true, nil
	}
	return false, err
}

// Unfreeze resumes a frozen container and fails on any other one. `incus
// start` would also start a container that was stopped meanwhile.
func Unfreeze(containerName string) error {
	_, err := incusQuery("-X", "PUT", "--wait", "--data", `{"action":"unfreeze"}`,
		fmt.Sprintf("/1.0/instances/%s/state?project=%s", url.PathEscape(containerName), url.QueryEscape(IncusProject)))
	return err
}
