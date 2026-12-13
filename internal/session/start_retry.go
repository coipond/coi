package session

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/network"
)

// StartWithAddressRetry wraps a container start with retries for the failure
// incus raises when the network has no free address (`Failed to start device
// "eth0": No available IP could not be found`). The pool is usually full only
// briefly — stopped containers hold their address until deleted and stale
// leases expire — so the retry waits with a backoff and deletes provably
// orphaned containers between attempts to free addresses sooner.

// addressRetryDelays are the waits before start attempts 2..5. The total wait
// is 100 s, about two minutes including the starts themselves.
var addressRetryDelays = []time.Duration{
	10 * time.Second,
	20 * time.Second,
	30 * time.Second,
	40 * time.Second,
}

// addressRetryWait waits d or until ctx is done, returning its error. A
// seam so tests do not sleep.
var addressRetryWait = func(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// StartWithAddressRetry runs start(containerName) and, while it fails with
// the "no free address" error, retries up to len(addressRetryDelays)+1
// times, logging every attempt. Before each wait it deletes provably
// orphaned stopped coi containers so their addresses go free. A lasting
// failure ends with container.ErrAddressPoolExhausted wrapping the last
// start error, after logging the network's DHCP leases. Success and any
// other error are returned unchanged, after the first attempt at most.
func StartWithAddressRetry(ctx context.Context, containerName string, start func(string) error, logger func(string)) error {
	attempts := len(addressRetryDelays) + 1
	var lastErr error
	for attempt := 1; ; attempt++ {
		lastErr = start(containerName)
		if lastErr == nil || !container.IsAddressAllocationFailure(lastErr) {
			return lastErr
		}
		if logger != nil {
			logger(fmt.Sprintf("Warning: container %s could not get a network address (attempt %d/%d): %v",
				containerName, attempt, attempts, lastErr))
		}
		if attempt == attempts {
			break
		}
		reclaimStaleContainerAddresses(containerName, logger)
		if err := addressRetryWait(ctx, addressRetryDelays[attempt-1]); err != nil {
			return err
		}
	}
	logAddressLeases(containerName, logger)
	return fmt.Errorf("%w after %d start attempts: %w", container.ErrAddressPoolExhausted, attempts, lastErr)
}

// coiSlotNameFormat matches a coi session container name —
// <prefix><8 hex identity>-<slot> — and nothing else: a "-backup" copy or a
// hand-named container is never swept.
func coiSlotNameFormat() *regexp.Regexp {
	return regexp.MustCompile(`^` + regexp.QuoteMeta(GetContainerPrefix()) + `[0-9a-f]{8}-[0-9]+$`)
}

// reclaimStaleContainerAddresses deletes stopped coi session containers that
// provably hold no live session, so the addresses they hold go free. A row
// must be stopped, explicitly non-persistent (user.coi.persistent = "false";
// unset or true is kept), named like a session slot, and its identity launch
// lock must be free — a launch in progress is exactly what a burst of starts
// looks like, and a container being created now must not be deleted. The
// lock is held across the delete and released after. Every skip is silent;
// a failed delete only warns. The listing is project-scoped, so containers
// of other incus projects are never seen.
func reclaimStaleContainerAddresses(self string, logger func(string)) {
	rows, err := listSlotInstances()
	if err != nil {
		if logger != nil {
			logger(fmt.Sprintf("Warning: could not list containers to free network addresses: %v", err))
		}
		return
	}
	slotRe := coiSlotNameFormat()
	for _, c := range rows {
		if c.Name == self || !container.StatusIsStopped(c.Status) || c.KeyValue != "false" || !slotRe.MatchString(c.Name) {
			continue
		}
		// The identity is the name without its "-<slot>" suffix.
		key := c.Name[:strings.LastIndex(c.Name, "-")]
		lockPath, err := launchLockFile(key)
		if err != nil {
			continue
		}
		f, err := flock.TryLock(lockPath)
		if err != nil {
			continue
		}
		err = container.DeleteContainer(c.Name)
		_ = f.Close()
		if err != nil {
			if logger != nil {
				logger(fmt.Sprintf("Warning: could not delete stopped container %s to free its network address: %v", c.Name, err))
			}
			continue
		}
		if logger != nil {
			logger(fmt.Sprintf("Deleted stopped container %s (no live session) to free its network address", c.Name))
		}
	}
}

// logAddressLeases logs the DHCP leases of the network the container's eth0
// is attached to, so the log of an exhausted pool shows who holds the
// addresses. Best effort: a failure only warns.
func logAddressLeases(containerName string, logger func(string)) {
	net, err := network.ContainerNetworkName(containerName)
	if err != nil {
		// A container whose NIC cannot be read still shares the bridge the
		// default profile names.
		net, err = network.GetIncusBridgeName()
		if err != nil {
			if logger != nil {
				logger(fmt.Sprintf("Warning: could not determine the incus network to list leases: %v", err))
			}
			return
		}
	}
	out, err := container.IncusOutput("network", "list-leases", net)
	if err != nil {
		if logger != nil {
			logger(fmt.Sprintf("Warning: could not list leases of incus network %s: %v", net, err))
		}
		return
	}
	if logger != nil {
		logger(fmt.Sprintf("Incus network %s leases:\n%s", net, strings.TrimSpace(out)))
	}
}
