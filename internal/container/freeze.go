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

// freezeLockWait bounds how long LockFreeze waits for another holder.
var freezeLockWait = 5 * time.Second

// freezeLockPoll is how often LockFreeze retries a held lock.
const freezeLockPoll = 5 * time.Millisecond

// LockFreeze takes the container's freeze lock and returns its release. It
// serializes everything in coi that freezes or unfreezes a container, across
// processes: a holder that freezes it only for a moment would otherwise undo
// a freeze that was asked for meanwhile and skipped as "already frozen". A
// lock that cannot be taken within freezeLockWait does not stop the caller:
// a freeze must not fail because of it.
func LockFreeze(ctx context.Context, containerName string) (release func()) {
	home, err := os.UserHomeDir()
	if err != nil {
		return func() {}
	}
	dir := filepath.Join(home, ".coi", "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}
	}
	path := filepath.Join(dir, containerName+".freeze.lock")
	ctx, cancel := context.WithTimeout(ctx, freezeLockWait)
	defer cancel()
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
	}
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
