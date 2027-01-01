package container

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	release, _ = lockFreeze(ctx, containerName)
	return release
}

// lockFreeze is LockFreeze that also reports whether it gave up while someone
// else held the lock.
func lockFreeze(ctx context.Context, containerName string) (release func(), busy bool) {
	path, err := freezeLockPath(containerName)
	if err != nil {
		return func() {}, false
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return func() {}, false
	}
	askAt := time.Now().Add(freezeLockWait)
	for {
		f, err := flock.TryLock(path)
		if err == nil {
			return func() { _ = f.Close() }, false
		}
		if !errors.Is(err, flock.ErrBusy) {
			return func() {}, false
		}
		select {
		case <-ctx.Done():
			return func() {}, true
		case <-time.After(freezeLockPoll):
		}
		if time.Now().After(askAt) {
			status, listed, err := ListedStatusContext(ctx, containerName)
			if err != nil || !listed || !StatusIsFrozen(status) {
				return func() {}, true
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
	if force && !freezeLockUsed(containerName) {
		return func() {}
	}
	ctx, cancel := context.WithTimeout(ctx, stopLockWait)
	defer cancel()
	return LockFreeze(ctx, containerName)
}

// SettleStatuses returns the statuses to act on for containers that Incus just
// listed as statuses. A holder of the freeze lock can keep a running container
// frozen for a moment: read as not running, it would be deleted, restarted or
// skipped. So the frozen ones are listed again under their locks, all with one
// Incus call; one that is gone then has an empty status. It fails when a lock
// stays held (stopLockWait) and the container frozen. The caller must hold none
// of the locks. They are taken in the order of the names, so that two callers
// cannot block each other.
func SettleStatuses(statuses []ContainerStatus) ([]ContainerStatus, error) {
	var frozen []string
	for _, c := range statuses {
		if StatusIsFrozen(c.Status) && freezeLockUsed(c.Name) {
			frozen = append(frozen, c.Name)
		}
	}
	if len(frozen) == 0 {
		return statuses, nil
	}
	slices.Sort(frozen)
	ctx, cancel := context.WithTimeout(context.Background(), stopLockWait)
	defer cancel()
	busy := make(map[string]bool)
	for _, name := range frozen {
		release, gaveUp := lockFreeze(ctx, name)
		defer release()
		busy[name] = gaveUp
	}
	filter := ""
	if len(frozen) == 1 {
		filter = "^" + regexp.QuoteMeta(frozen[0]) + "$"
	}
	listed, err := ListContainerStatuses(filter)
	if err != nil {
		return nil, err
	}
	now := make(map[string]string, len(listed))
	for _, c := range listed {
		now[c.Name] = c.Status
	}
	settled := slices.Clone(statuses)
	for i, c := range settled {
		gaveUp, again := busy[c.Name]
		if !again {
			continue
		}
		if gaveUp && StatusIsFrozen(now[c.Name]) {
			return nil, fmt.Errorf("container %s is frozen while another coi process changes it", c.Name)
		}
		settled[i].Status = now[c.Name]
	}
	return settled, nil
}

// SettledStatus is ListedStatus with SettleStatuses applied.
func SettledStatus(containerName string) (status string, listed bool, err error) {
	status, listed, err = ListedStatus(containerName)
	if err != nil || !listed {
		return status, listed, err
	}
	settled, err := SettleStatuses([]ContainerStatus{{Name: containerName, Status: status}})
	if err != nil {
		return "", true, err
	}
	return settled[0].Status, settled[0].Status != "", nil
}

// freezeLockUsed reports whether anyone ever took the container's freeze lock.
func freezeLockUsed(containerName string) bool {
	path, err := freezeLockPath(containerName)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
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
