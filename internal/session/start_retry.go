package session

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/tool"
)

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

// sweptContainerManager hands the sweep the manager it saves and deletes a
// container through. A seam so tests fake the save and delete without incus.
var sweptContainerManager = func(name string) container.ContainerManager {
	return container.NewManager(name)
}

// StartWithAddressRetry runs start(containerName) and, while it fails with a
// network-device error, retries up to len(addressRetryDelays)+1 times,
// logging every attempt. For a slot name it holds the target's cleanup lock
// across the attempts and waits, so a sweep from another start — which
// skips containers whose cleanup lock is held — never saves and deletes this
// container between attempts, and a concurrent Cleanup of the same container
// waits for the retry up to cleanupLockTimeout (60 s) before continuing
// without the lock. The sweep only ever handles slot names, so the lock is
// taken only for them: taking it for any other name would leave a lock file
// behind for a container no sweep can touch. If the lock is already held,
// its holder is deciding the container's fate and the attempts' own errors
// speak for the rest.
// Only the "no free address" cause is transient: for it, before each
// wait the sweep saves and deletes provably stale stopped coi containers so
// their addresses go free. A lasting "no free address" failure ends with
// container.ErrAddressPoolExhausted wrapping the last start error, after
// logging the network's DHCP leases; any other network-device failure ends
// with the last start error unchanged. Success and any other error are
// returned unchanged, after the first attempt at most.
func StartWithAddressRetry(ctx context.Context, containerName string, start func(string) error, logger func(string)) error {
	if _, _, err := ParseContainerName(containerName); err == nil {
		if lock, err := tryCleanupLock(containerName); err == nil {
			defer lock.Close()
		}
	}
	attempts := len(addressRetryDelays) + 1
	var lastErr error
	for attempt := 1; ; attempt++ {
		lastErr = start(containerName)
		if lastErr == nil || !container.IsNetworkDeviceStartFailure(lastErr) {
			return lastErr
		}
		exhausted := container.IsAddressPoolExhausted(lastErr)
		if logger != nil {
			reason := "failed to start on its network device"
			if exhausted {
				reason = "could not get a network address"
			}
			logger(fmt.Sprintf("Warning: container %s %s (attempt %d/%d): %v",
				containerName, reason, attempt, attempts, lastErr))
		}
		if attempt == attempts {
			break
		}
		if exhausted {
			reclaimStaleContainerAddresses(containerName, logger)
		}
		if err := addressRetryWait(ctx, addressRetryDelays[attempt-1]); err != nil {
			return err
		}
	}
	if container.IsAddressPoolExhausted(lastErr) {
		logAddressLeases(containerName, logger)
		return fmt.Errorf("%w after %d start attempts: %w", container.ErrAddressPoolExhausted, attempts, lastErr)
	}
	return lastErr
}

// listPrefixInstances lists the names, statuses and PersistentConfigKey of
// every instance whose name starts with the coi container prefix, across all
// session identities: the address sweep looks past this identity's slots.
// Name and status columns only (CSV), like listSlotInstances. A variable so
// tests can stub Incus.
var listPrefixInstances = func() ([]container.ContainerStatus, error) {
	return container.ListContainerStatusesKey("^"+regexp.QuoteMeta(GetContainerPrefix()), PersistentConfigKey)
}

// reclaimStaleContainerAddresses frees the network addresses of stopped coi
// session containers, so a start that found no free address can succeed. A
// row is a candidate only when it is stopped, explicitly non-persistent
// (user.coi.persistent = "false"; unset or true is kept), named like a
// session slot, and not the container being started. Each candidate is then
// saved and deleted by reclaimStoppedContainer only if it is provably safe to
// delete. The sessions dirs are scanned once for the whole sweep, whatever
// the candidate count, and not at all when there is no candidate. The listing
// is project-scoped, so containers of other incus projects are never seen.
func reclaimStaleContainerAddresses(self string, logger func(string)) {
	rows, err := listPrefixInstances()
	if err != nil {
		if logger != nil {
			logger(fmt.Sprintf("Warning: could not list containers to free network addresses: %v", err))
		}
		return
	}
	var candidates []string
	for _, c := range rows {
		if c.Name == self || !container.StatusIsStopped(c.Status) || c.KeyValue != "false" {
			continue
		}
		candidates = append(candidates, c.Name)
	}
	if len(candidates) == 0 {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	owners := newestSessionsByContainer(filepath.Join(home, ".coi"), allSessionsTools(tool.GetDefault()))
	for _, name := range candidates {
		reclaimStoppedContainer(name, owners[name], logger)
	}
}

// reclaimStoppedContainer frees one stopped slot container's address, saving
// its session data first when a saved session owns it; owner is that session
// as found by the sweep's single scan, the zero value when no saved session
// names the container. It takes the identity launch lock and the container's
// cleanup lock — both held across the save and delete and released on every
// path — and skips the container when either is busy: a launch, a cleanup or
// another start's retry in progress means it is not a leftover, and a launch
// is exactly what a burst of starts looks like. It deletes only when no
// saved session names the container, when the container was created after
// the nominating save, or when the save succeeds; a failed save or an
// unreadable creation time keeps it, so the address stays taken rather than
// losing a conversation. Every skip is silent; a failed delete only warns.
func reclaimStoppedContainer(name string, owner containerOwner, logger func(string)) {
	hash, _, err := ParseContainerName(name)
	if err != nil {
		return
	}
	lockPath, err := launchLockFile(GetContainerPrefix() + hash)
	if err != nil {
		return
	}
	launch, err := flock.TryLock(lockPath)
	if err != nil {
		return
	}
	defer launch.Close()
	cleanup, err := tryCleanupLock(name)
	if err != nil {
		return
	}
	defer cleanup.Close()

	logf := func(msg string) {
		if logger != nil {
			logger(msg)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	baseDir := filepath.Join(home, ".coi")
	mgr := sweptContainerManager(name)
	if owner.id == "" || owner.tool.ConfigDirName() == "" {
		deleteSweptContainer(mgr, name, logf, fmt.Sprintf("Deleted stopped container %s (no live session) to free its network address", name))
		return
	}
	created, err := leftoverCreatedAt(mgr)
	if err != nil {
		logf(fmt.Sprintf("Warning: could not read when stopped container %s was created, so its session may not be safe to delete: keeping it", name))
		return
	}
	if !savedAfterCreation(owner.savedAt, created) {
		deleteSweptContainer(mgr, name, logf, fmt.Sprintf("Deleted stopped container %s (created after its session last saved) to free its network address", name))
		return
	}
	sessionsDir := GetSessionsDir(baseDir, owner.tool)
	if err := saveSessionData(mgr, name, owner.id, owner.md.Persistent, owner.md.ProfileName, owner.md.ProfileFromDefault, owner.md.Workspace, sessionsDir, owner.tool, logf, func(string) {}); err != nil {
		logf(fmt.Sprintf("Warning: could not save session %s from stopped container %s before deleting it (%v): keeping it so its conversation is not lost", owner.id, name, err))
		return
	}
	deleteSweptContainer(mgr, name, logf, fmt.Sprintf("Saved session %s and deleted stopped container %s to free its network address", owner.id, name))
}

// deleteSweptContainer deletes a swept container and logs okMsg on success or
// a warning on failure.
func deleteSweptContainer(mgr container.ContainerManager, name string, logf func(string), okMsg string) {
	if err := mgr.Delete(true); err != nil {
		logf(fmt.Sprintf("Warning: could not delete stopped container %s to free its network address: %v", name, err))
		return
	}
	logf(okMsg)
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
