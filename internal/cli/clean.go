package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/cleanup"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

var (
	cleanAll               bool
	cleanForce             bool
	cleanSessions          bool
	cleanOrphans           bool
	cleanPools             bool
	cleanDryRun            bool
	cleanIncludePersistent bool
)

// cleanNow is the clock [clean] stopped_older_than is measured against.
var cleanNow = time.Now

// auditLogFreshWindow is how recently an audit log must have been written
// for coi clean to treat it as live even when its lock is free: a monitor
// started before the sidecar lock existed (coi v0.19.0) runs the old code -
// plain O_APPEND, no lock - until its container stops, and the security
// monitor writes every poll (seconds). A log written inside the window may
// still gain entries from such a writer, so clean leaves it for a later
// pass; a stopped container's log stops aging the moment its monitor exits.
const auditLogFreshWindow = 10 * time.Minute

// auditNFTLogFreshWindow is auditLogFreshWindow for a "-nft" log: the nft
// monitor writes only when it sees a threat, so a quiet log says nothing
// about whether a pre-lock monitor still holds it. A week of silence does.
const auditNFTLogFreshWindow = 7 * 24 * time.Hour

var cleanCmd = &cobra.Command{
	Use:   "clean",
	Short: "Cleanup containers, sessions, and orphaned resources",
	Long: `Cleanup stopped containers, old session data, and orphaned system resources.

By default, cleans only stopped containers. Use flags to control what gets cleaned.
Running and frozen containers are never deleted.

Persistent containers are kept (stopped is their normal idle state), also
by --pools and --all: coi clean prints how many it kept. Add
--include-persistent to delete them too; the lists mark them "(persistent)".

The default step also bounds the monitoring audit logs in ~/.coi/audit:
day files whose whole day is older than [monitoring]
audit_log_retention_days (default 30 days, 0 keeps everything) are deleted
whole, aged entries are pruned out of the legacy single-file logs, and
temp files left by a killed prune are swept. A log whose monitor daemon
or session supervisor is still running (its lock is held) is skipped, also
for containers outside this project, and so is the log of any listed
container that is not stopped. --dry-run only counts what would go.

The default step also removes stale lock files in ~/.coi/locks: launch,
cleanup and publish locks of containers that no longer exist in any Incus
project. A lock held by a launch, cleanup or publish in progress is kept.
--dry-run only counts what would go.

Set [clean] stopped_older_than in the config or a profile (e.g. "7d", "36h")
to keep recently used stopped containers: coi clean then deletes only stopped
containers whose Incus last_used_at is older than that. Incus sets
last_used_at when a container starts, not when it stops, so the age counts
from the container's last start (its creation, if never started: also for a
forensic copy). Unset, stopped containers of any age are deleted, forensic
copies included; a forensic copy is never persistent, even when its
original is. A profile's value applies with --profile, else from the
[defaults] profile. A project's .coi/config.toml or .coi/profiles cannot
set it: use ~/.coi/config.toml, a profile under ~/.coi/profiles or
COI_CONFIG.

Orphaned resources include:
- Orphaned veth interfaces (host veths coi recorded for its containers, with
  no master bridge and not used by any Incus instance)
- Orphaned nft rules (ip coi forward chain rules for container IPs that no longer exist)
- Orphaned iptables bridge rules (coi-bridge-forward rules with no containers running)

The --pools flag detects Coi containers in storage pools that are not
referenced by any profile loaded in the current directory and offers to
remove the stopped ones (persistent ones only with --include-persistent).
The pool itself is never deleted. Note that Coi can only see profiles in
~/.coi/ and the current ./.coi/ — pools may still be in use by other
projects on this machine.

Examples:
  coi clean                    # Clean stopped containers, keep persistent ones
  coi clean --include-persistent # Also delete stopped persistent containers
  coi clean --sessions         # Clean saved session data
  coi clean --orphans          # Clean orphaned veths and nft rules
  coi clean --pools            # Clean Coi containers in unreferenced pools
  coi clean --all              # Clean everything
  coi clean --all --force      # Clean without confirmation
  coi clean --orphans --dry-run # Show what orphans would be cleaned
`,
	Args: usageArgs(cobra.NoArgs),
	RunE: app.cleanCommand,
}

func init() {
	cleanCmd.Flags().BoolVarP(&cleanAll, "all", "a", false, "Clean stopped containers (not persistent ones), sessions, and orphaned resources")
	cleanCmd.Flags().BoolVarP(&cleanForce, "force", "f", false, "Skip confirmation prompts")
	cleanCmd.Flags().BoolVar(&cleanSessions, "sessions", false, "Clean saved session data")
	cleanCmd.Flags().BoolVar(&cleanOrphans, "orphans", false, "Clean orphaned veths and nft rules")
	cleanCmd.Flags().BoolVar(&cleanPools, "pools", false, "Clean Coi containers in unreferenced storage pools")
	cleanCmd.Flags().BoolVar(&cleanDryRun, "dry-run", false, "Show what would be cleaned without making changes")
	cleanCmd.Flags().BoolVar(&cleanIncludePersistent, "include-persistent", false, "Also delete persistent containers (stopped ones, and with --pools stopped ones in an unreferenced pool)")
}

func (a *App) cleanCommand(cmd *cobra.Command, args []string) error {
	// Get configured tool to determine tool-specific sessions directory
	toolInstance, err := getConfiguredTool(a.cfg)
	if err != nil {
		return err
	}

	// Get tool-specific sessions directory
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("failed to get home directory: %w", err)
	}
	baseDir := filepath.Join(homeDir, ".coi")
	sessionsDir := session.GetSessionsDir(baseDir, toolInstance)

	sessionsDirs := session.AllSessionsDirs(baseDir, toolInstance)
	cleaned := 0

	cleanStoppedStep := cleanAll || !cleanSessions
	cleanPoolsStep := cleanAll || cleanPools
	cleanSessionsStep := cleanAll || cleanSessions

	// One listing for every step, read before --sessions deletes the saved
	// sessions that mark containers created before the persistence key as
	// persistent. --sessions alone needs it only to delete such a session,
	// and works without it.
	var containers []ContainerInfo
	var persistent map[string]bool
	if cleanStoppedStep || cleanPoolsStep || (!cleanDryRun && hasPersistentSession(sessionsDir)) {
		containers, err = listActiveContainers()
		switch {
		case err != nil && (cleanStoppedStep || cleanPoolsStep):
			return fmt.Errorf("failed to list containers: %w", err)
		case err != nil:
			fmt.Fprintf(os.Stderr, "Warning: could not list containers to keep persistent ones marked: %v\n", err)
		}
		_, persistent = containerSessionInfo(containers, sessionsDirs)
		if !cleanDryRun {
			markSessionPersistent(containers, persistent)
		}
	}

	// Clean stopped containers
	var olderThan time.Duration
	if cleanStoppedStep {
		retention := a.cleanRetention(cmd)
		var err error
		olderThan, err = retention.StoppedOlderThanDuration()
		if err != nil {
			return &config.ConfigError{Err: err}
		}
		count, cancelled, err := cleanStoppedContainers(containers, persistent, olderThan, retention.StoppedOlderThan)
		if err != nil {
			return err
		}
		if cancelled {
			return nil
		}
		cleaned += count
	}

	if cleanStoppedStep {
		retentionDays := config.IntVal(a.cfg.Monitoring.AuditLogRetentionDays)
		pruned, err := pruneAuditLogs(retentionDays, cleanDryRun, liveContainerNames(containers))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: audit log pruning failed: %v\n", err)
		} else if pruned > 0 {
			if cleanDryRun {
				fmt.Printf("Would prune %d audit log entries older than %d day(s)\n", pruned, retentionDays)
			} else {
				fmt.Printf("Pruned %d audit log entries older than %d day(s)\n", pruned, retentionDays)
				cleaned += pruned
			}
		}
	}

	if cleanStoppedStep {
		names, err := container.ListContainerNamesAllProjects()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not list containers to prune stale lock files: %v\n", err)
		} else {
			existing := make(map[string]bool, len(names))
			for _, name := range names {
				existing[name] = true
			}
			if cleanDryRun {
				// The stopped step deletes these in a real run, so their
				// locks are stale there: the dry-run count must match.
				gone, _, _ := stoppedContainerNames(containers, persistent, cleanIncludePersistent, olderThan, cleanNow())
				for _, name := range gone {
					delete(existing, name)
				}
			}
			removed, err := pruneStaleLocks(existing, cleanDryRun)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: lock file pruning failed: %v\n", err)
			} else if removed > 0 {
				if cleanDryRun {
					fmt.Printf("Would remove %d stale lock file(s)\n", removed)
				} else {
					fmt.Printf("Removed %d stale lock file(s)\n", removed)
					cleaned += removed
				}
			}
		}
	}

	// Clean saved sessions
	if cleanSessionsStep {
		count, cancelled, err := cleanSavedSessions(sessionsDir)
		if err != nil {
			return err
		}
		if cancelled {
			return nil
		}
		cleaned += count
	}

	// Clean orphaned resources (veths and nft rules)
	if cleanAll || cleanOrphans {
		count, cancelled := cleanOrphanedResources()
		if cancelled {
			return nil
		}
		cleaned += count
	}

	// Clean Coi containers in unreferenced storage pools
	if cleanPoolsStep {
		count, cancelled, err := a.cleanUnreferencedPools(persistent)
		if err != nil {
			return err
		}
		if cancelled {
			return nil
		}
		cleaned += count
	}

	if cleanDryRun {
		fmt.Println("\n[Dry run] No changes made.")
		return nil
	}

	// Clean stale immutable locks (after dry-run check to avoid side effects)
	{
		logger := func(msg string) { fmt.Println(msg) }
		immutableCleaned := session.CleanStaleImmutableLocks(logger)
		if immutableCleaned > 0 {
			fmt.Printf("Cleaned %d stale immutable lock(s)\n", immutableCleaned)
			cleaned += immutableCleaned
		}
	}

	if cleaned > 0 {
		fmt.Printf("\n✓ Cleaned %d item(s)\n", cleaned)
	} else {
		fmt.Println("\nNothing to clean.")
	}

	return nil
}

// cleanRetention returns the [clean] settings in effect: the loaded config
// (with --profile applied), else the [defaults] profile's over the config.
// Only [clean] is taken from the [defaults] profile: applying all of it would
// change the global storage pool that --pools treats as referenced. An
// unknown [defaults] profile warns, as on the other operational commands.
func (a *App) cleanRetention(cmd *cobra.Command) config.CleanConfig {
	retention := a.cfg.Clean
	name, err := a.defaultProfileFallbackName(cmd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: %v (continuing without the default profile)\n", err)
		return retention
	}
	if name == "" {
		return retention
	}
	if p, _ := a.cfg.LookupProfile(name); p != nil && p.Clean != nil && p.Clean.StoppedOlderThan != "" {
		retention.StoppedOlderThan = p.Clean.StoppedOlderThan
	}
	return retention
}

// cleanStoppedContainers removes the stopped containers among containers last
// used more than olderThan ago (0: all stopped containers); limit is the
// configured value, for messages. Containers that persistent maps to true
// are kept unless --include-persistent.
// Returns (count cleaned, was cancelled, error).
func cleanStoppedContainers(containers []ContainerInfo, persistent map[string]bool, olderThan time.Duration, limit string) (int, bool, error) {
	fmt.Println("Checking for stopped Coi containers...")

	stoppedContainers, keptPersistent, keptProtected := stoppedContainerNames(containers, persistent, cleanIncludePersistent, olderThan, cleanNow())

	if len(stoppedContainers) == 0 {
		switch {
		case keptPersistent > 0 || keptProtected > 0:
			fmt.Println("  (no stopped containers to delete)")
		case olderThan > 0:
			fmt.Printf("  (no stopped containers last used more than %s ago)\n", limit)
		default:
			fmt.Println("  (no stopped containers found)")
		}
		printKeptPersistent(keptPersistent, "stopped persistent container(s)")
		printKeptProtected(keptProtected)
		return 0, false, nil
	}

	fmt.Printf("Found %d stopped container(s):\n", len(stoppedContainers))
	for _, name := range stoppedContainers {
		if persistent[name] {
			fmt.Printf("  - %s (persistent)\n", name)
		} else {
			fmt.Printf("  - %s\n", name)
		}
	}
	printKeptPersistent(keptPersistent, "stopped persistent container(s)")
	printKeptProtected(keptProtected)

	if cleanDryRun {
		return 0, false, nil
	}

	if !cleanForce {
		if !confirmYN("\nDelete these containers? [y/N]: ") {
			fmt.Println("Cancelled.")
			return 0, true, nil
		}
	}

	listedUUID := make(map[string]string, len(containers))
	for _, c := range containers {
		listedUUID[c.Name] = c.UUID
	}
	cleaned := 0
	for _, name := range stoppedContainers {
		release, ok, _ := lockStillStopped(name, listedUUID[name])
		if !ok {
			continue
		}
		fmt.Printf("Deleting container %s...\n", name)
		// Reclaim host-side firewall artefacts before deleting (#696 item 4):
		// the default reap path used to delete with zero nft cleanup. These
		// containers are already Stopped, so they hold no DHCP lease and their
		// IP is unresolvable here — GetContainerIPFast would only burn ~2s of
		// retries and still return "". So pass "" and reclaim the NAME-keyed
		// coi6-<name> IPv6 block; the IP-keyed coi-<ip> bundle + monitoring LOG
		// rules are left to the orphan sweep (coi clean --orphans), which
		// matches on the rules themselves rather than a live IP.
		cleanupContainerFirewall(name, "")
		mgr := container.NewManager(name)
		if err := mgr.Delete(true); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Failed to delete %s: %v\n", name, err)
		} else {
			cleaned++
		}
		release()
	}

	return cleaned, false, nil
}

// lockStillStopped makes the delete of a container listed as stopped safe
// against what happened since the listing (the confirmation prompt can take
// any time): it takes the container's launch, cleanup and publish locks, so
// no coi launch can start or recreate it, no session Cleanup is saving it and
// no publish is reading it (a launch and a Cleanup take these locks for
// slot-named containers only), then asks Incus again. It reports false, after
// saying why, when a lock is busy, the container is gone or no longer stopped,
// or it is another instance than the one listed (its UUID changed). On true
// the caller deletes, then calls release. On false, liveStatus is the
// container's current status when it exists and is not stopped, "" for every
// other outcome.
func lockStillStopped(name, listedUUID string) (release func(), ok bool, liveStatus string) {
	release, err := session.TryLockForDelete(name)
	if err != nil {
		if errors.Is(err, flock.ErrBusy) {
			fmt.Printf("Skipping %s: a coi launch, cleanup or publish of it is in progress\n", name)
		} else {
			fmt.Fprintf(os.Stderr, "Warning: Skipping %s: could not lock it for deletion: %v\n", name, err)
		}
		return nil, false, ""
	}
	statuses, err := container.ListContainerStatusesKey("^"+regexp.QuoteMeta(name)+"$", uuidConfigKey)
	var now *container.ContainerStatus
	for i := range statuses {
		if statuses[i].Name == name {
			now = &statuses[i]
		}
	}
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "Warning: Skipping %s: could not check it again before deleting: %v\n", name, err)
	case now == nil:
		fmt.Printf("Skipping %s: it no longer exists\n", name)
	case !container.StatusIsStopped(now.Status):
		fmt.Printf("Skipping %s: it is %s now\n", name, now.Status)
		release()
		return nil, false, now.Status
	case listedUUID != "" && now.KeyValue != listedUUID:
		fmt.Printf("Skipping %s: it was recreated since it was listed\n", name)
	default:
		return release, true, ""
	}
	release()
	return nil, false, ""
}

// stoppedContainerNames returns the stopped containers whose LastUsed is more
// than olderThan before now (olderThan 0: every stopped container), how many
// of those it left out because persistent marks them and includePersistent is
// false, and how many delete-protected ones it left out (protection is never
// a flag away — only `coi container unprotect` removes it).
func stoppedContainerNames(containers []ContainerInfo, persistent map[string]bool, includePersistent bool, olderThan time.Duration, now time.Time) ([]string, int, int) {
	names := []string{}
	kept := 0
	keptProtected := 0
	for _, c := range containers {
		if !container.StatusIsStopped(c.Status) {
			continue
		}
		if olderThan > 0 && (c.LastUsed.IsZero() || now.Sub(c.LastUsed) <= olderThan) {
			continue
		}
		if c.Protected {
			keptProtected++
			continue
		}
		if persistent[c.Name] && !includePersistent {
			kept++
			continue
		}
		names = append(names, c.Name)
	}
	return names, kept, keptProtected
}

// liveContainerNames returns the names of the listed containers that are
// not stopped (running, frozen, starting): their monitors may hold their
// audit logs.
func liveContainerNames(containers []ContainerInfo) map[string]bool {
	live := make(map[string]bool)
	for _, c := range containers {
		if !container.StatusIsStopped(c.Status) {
			live[c.Name] = true
		}
	}
	return live
}

// auditLogContainer returns the container whose monitor writes the audit
// log name: "<container>.jsonl" (security monitor) or
// "<container>-nft.jsonl" (nft monitor); nft reports the latter.
func auditLogContainer(name string) (containerName string, nft bool) {
	base := strings.TrimSuffix(name, ".jsonl")
	if c, ok := strings.CutSuffix(base, "-nft"); ok {
		return c, true
	}
	return base, false
}

// pruneAuditLogs bounds the host-side audit logs in ~/.coi/audit: day files
// whose whole day is older than retentionDays are deleted, and aged entries
// are pruned out of the legacy single-file logs. A log whose lock is held is
// skipped: its monitor daemon is appending to it and bounds it itself, and
// pruning a file another process appends to would orphan those writes. A log
// whose container's supervisor lock (~/.coi/run/<c>.supervisor.lock) is held
// is skipped too: the supervisor holds it for its whole life, so it covers a
// monitor that predates the sidecar lock even when the listing does not.
// The listing is scoped to the current [incus] project and prefix while
// ~/.coi/audit holds the logs of every project, so the lock decides for the
// logs it does not cover; a log of a container in live (see
// liveContainerNames) is skipped too, which also covers a live monitor that
// predates the lock.
// retentionDays <= 0 keeps everything. dryRun counts without deleting.
// Returns the number of entries removed.
func pruneAuditLogs(retentionDays int, dryRun bool, live map[string]bool) (int, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return 0, err
	}
	dir := filepath.Join(home, ".coi", "audit")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	// A process killed mid-prune leaves its temp file; nothing else removes
	// it (the sweep here also covers logs whose container is long gone).
	if !dryRun {
		monitor.RemoveStaleAuditPruneTemps(dir)
	}
	olderThan := time.Duration(retentionDays) * 24 * time.Hour
	cutoff := cleanNow().Add(-olderThan)

	// Group the directory by the log each file belongs to: the legacy
	// single file and the day files whose whole day has aged. Fresh day
	// files are no work and are dropped here.
	logs := map[string]*auditLogFiles{}
	var bases []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		base, day, isDay := auditfile.ParseDayName(name)
		if isDay {
			if !auditfile.Aged(day, cutoff) {
				continue
			}
		} else {
			base = name
		}
		l := logs[base]
		if l == nil {
			l = &auditLogFiles{}
			logs[base] = l
			bases = append(bases, base)
		}
		if isDay {
			l.agedDays = append(l.agedDays, filepath.Join(dir, name))
		} else {
			l.legacy = e
		}
	}
	sort.Strings(bases)

	pruned := 0
	for _, base := range bases {
		l := logs[base]
		containerName, nft := auditLogContainer(base)
		if live[containerName] {
			continue
		}
		// A live writer that predates the sidecar lock holds the legacy log
		// with plain O_APPEND and takes nothing: a fresh mtime says it may
		// still append, so leave the legacy log for a later pass. Day files
		// are written only by lock-taking daemons and by policyaudit.Write,
		// which writes today's file - never an aged one.
		legacyPath := filepath.Join(dir, base)
		legacyFresh := false
		if l.legacy != nil {
			fresh := auditLogFreshWindow
			if nft {
				fresh = auditNFTLogFreshWindow
			}
			if info, err := l.legacy.Info(); err == nil && cleanNow().Sub(info.ModTime()) < fresh {
				legacyFresh = true
			}
		}
		if len(l.agedDays) == 0 && (l.legacy == nil || legacyFresh) {
			continue
		}
		// An nft log probes the un-cut name too: "<x>-nft.jsonl" is also
		// the security log of a container named "<x>-nft".
		held, err := supervisorLockHeld(containerName)
		if err == nil && !held && nft {
			held, err = supervisorLockHeld(strings.TrimSuffix(base, ".jsonl"))
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to check the supervisor of %s: %v\n", base, err)
			continue
		}
		if held {
			continue
		}
		// A dry run only counts, so when no sidecar exists it counts
		// without locking: taking the lock would create the file.
		var lock *os.File
		if _, statErr := os.Stat(monitor.AuditLockPath(legacyPath)); !dryRun || statErr == nil {
			var err error
			lock, err = monitor.TryLockAuditLog(legacyPath)
			if err != nil {
				if !errors.Is(err, monitor.ErrAuditLogBusy) {
					fmt.Fprintf(os.Stderr, "Warning: failed to lock %s: %v\n", base, err)
				}
				continue
			}
		}
		n, err := pruneAuditLogFiles(l, legacyPath, olderThan, legacyFresh, dryRun)
		if lock != nil {
			lock.Close()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to prune %s: %v\n", base, err)
			continue
		}
		pruned += n
	}
	return pruned, nil
}

// lockOwnerExists reports whether the container a lock file belongs to is
// among existing: a cleanup or publish lock (<container>.cleanup.lock or
// <container>.publish.lock) names one container exactly; a launch lock
// <prefix><identity>.lock guards the slot family <prefix><identity>-<slot>,
// so any existing name under that identity keeps it.
func lockOwnerExists(name string, existing map[string]bool) bool {
	for _, suffix := range []string{".cleanup.lock", ".publish.lock"} {
		if containerName, ok := strings.CutSuffix(name, suffix); ok {
			return existing[containerName]
		}
	}
	key := strings.TrimSuffix(name, ".lock")
	for n := range existing {
		if strings.HasPrefix(n, key+"-") {
			return true
		}
	}
	return false
}

// pruneLocksSwapHook runs between taking a lock file's flock and re-checking
// that the path still names the locked inode. A seam for the replace-race
// test (clean_test.go); nil in production.
var pruneLocksSwapHook func(path string)

// pruneLocksRemove unlinks a stale lock file while its flock is still held.
// A seam for the unlink-under-lock test (clean_test.go), which probes the
// flock at unlink time; production is os.Remove.
var pruneLocksRemove = os.Remove

// pruneStaleLocks removes the per-container lock files of ~/.coi/locks
// whose container is gone from every Incus project: launch locks
// (<prefix><identity>.lock), cleanup locks (<container>.cleanup.lock) and
// publish locks (<container>.publish.lock).
// A host that creates a new container per session (CoiPond) otherwise
// grows one file per session forever. A lock another process holds is
// skipped, never waited on: its holder is mid-launch or mid-cleanup.
// Before unlinking, the path is re-checked to still name the locked
// inode, so a file replaced after the lock belongs to whoever replaced
// it; a taker arriving after the unlink recreates the file
// (flock.TryLock creates it), so mutual exclusion never depends on the
// file surviving. existing names every instance Incus reports, in every
// project: the lock dir spans projects and prefixes while coi's own
// listing does not. dryRun counts without removing. Returns the number
// of lock files removed (or, dry run, to remove).
func pruneStaleLocks(existing map[string]bool, dryRun bool) (int, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return 0, err
	}
	dir := filepath.Join(home, ".coi", "locks")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	pruned := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".lock") || lockOwnerExists(name, existing) {
			continue
		}
		path := filepath.Join(dir, name)
		// A dry run must not create a lock file that vanished since the
		// listing, so it locks only what is still there.
		if dryRun {
			if _, err := os.Stat(path); err != nil {
				continue
			}
		}
		f, err := flock.TryLock(path)
		if err != nil {
			if !errors.Is(err, flock.ErrBusy) {
				fmt.Fprintf(os.Stderr, "Warning: failed to lock %s: %v\n", name, err)
			}
			continue
		}
		if pruneLocksSwapHook != nil {
			pruneLocksSwapHook(path)
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			continue
		}
		if cur, err := os.Stat(path); err != nil || !os.SameFile(info, cur) {
			_ = f.Close()
			continue
		}
		if dryRun {
			_ = f.Close()
			pruned++
			continue
		}
		// Remove while holding the lock: releasing first would let a taker
		// lock this inode just before it disappears.
		err = pruneLocksRemove(path)
		_ = f.Close()
		if err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Warning: failed to remove %s: %v\n", name, err)
			continue
		}
		pruned++
	}
	return pruned, nil
}

// auditLogFiles groups the files of one container's audit log that coi
// clean has work on: the legacy single-file log (nil if none) and its aged
// day files.
type auditLogFiles struct {
	legacy   os.DirEntry
	agedDays []string
}

// pruneAuditLogFiles deletes one log's aged day files, counting their
// entries, and prunes the legacy log unless its freshness gate is set. The
// caller holds the log's lock. dryRun counts without deleting.
func pruneAuditLogFiles(l *auditLogFiles, legacyPath string, olderThan time.Duration, legacyFresh, dryRun bool) (int, error) {
	pruned := 0
	for _, day := range l.agedDays {
		n, err := auditfile.CountLines(day)
		if err != nil {
			return pruned, err
		}
		pruned += n
		if !dryRun {
			if err := os.Remove(day); err != nil && !os.IsNotExist(err) {
				return pruned, err
			}
		}
	}
	if l.legacy != nil && !legacyFresh {
		n, err := monitor.PruneAuditFile(legacyPath, olderThan, cleanNow(), dryRun)
		if err != nil {
			return pruned, err
		}
		pruned += n
	}
	return pruned, nil
}

// printKeptPersistent says how many persistent containers (what) coi clean
// kept and how to delete them.
func printKeptPersistent(kept int, what string) {
	if kept > 0 {
		fmt.Printf("Kept %d %s; add --include-persistent to delete them.\n", kept, what)
	}
}

// printKeptProtected says how many delete-protected containers coi clean kept:
// no clean flag overrides protection, only `coi container unprotect` does.
func printKeptProtected(kept int) {
	if kept > 0 {
		fmt.Printf("Kept %d delete-protected container(s); to delete them: %s, then run coi clean again.\n", kept, container.UnprotectRemedy("<name>"))
	}
}

// keptNotStopped counts the containers coi clean --pools kept because Incus
// does not report them as stopped: running and frozen ones in live, every
// other state in other, named by the status Incus reported ("Unknown" when
// it reported none). Containers the re-check before a delete found not
// stopped are added too, so the printed counts match what the run kept.
type keptNotStopped struct {
	live, other int
	states      map[string]bool
}

// add counts one kept container under the state Incus reported for it.
func (k *keptNotStopped) add(status string) {
	if container.StatusIsRunning(status) || container.StatusIsFrozen(status) {
		k.live++
		return
	}
	k.other++
	if status == "" {
		status = "Unknown"
	} else {
		// The listing reports states title-cased ("Error") and the re-check
		// CSV upper-cased ("ERROR"): one state must be named once.
		status = strings.ToUpper(status[:1]) + strings.ToLower(status[1:])
	}
	k.states[status] = true
}

// print says the kept counts, one line per group, only for non-empty ones.
func (k *keptNotStopped) print() {
	if k.live > 0 {
		fmt.Printf("Kept %d running or frozen container(s) in unreferenced pools; coi clean never deletes them.\n", k.live)
	}
	if k.other == 0 {
		return
	}
	names := make([]string, 0, len(k.states))
	for s := range k.states {
		names = append(names, s)
	}
	sort.Strings(names)
	fmt.Printf("Kept %d container(s) in another state (%s) in unreferenced pools; coi clean deletes only stopped containers.\n", k.other, strings.Join(names, ", "))
}

// markSessionPersistent sets the persistence key on the containers only a
// saved session marks persistent, so they stay persistent once that session
// is deleted (coi clean --sessions).
func markSessionPersistent(containers []ContainerInfo, persistent map[string]bool) {
	for _, c := range containers {
		if c.PersistentSet || !persistent[c.Name] {
			continue
		}
		if err := container.MarkPersistent(context.Background(), c.Name); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Failed to mark %s persistent: %v\n", c.Name, err)
		}
	}
}

// hasPersistentSession reports whether a saved session in sessionsDir is of a
// persistent container.
func hasPersistentSession(sessionsDir string) bool {
	entries, _ := os.ReadDir(sessionsDir)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		md, err := session.LoadSessionMetadata(filepath.Join(sessionsDir, entry.Name(), "metadata.json"))
		if err == nil && md.Persistent {
			return true
		}
	}
	return false
}

// cleanSavedSessions finds and removes saved session data.
// Returns (count cleaned, was cancelled, error).
func cleanSavedSessions(sessionsDir string) (int, bool, error) {
	fmt.Println("\nChecking for saved session data...")

	entries, err := os.ReadDir(sessionsDir)
	if err != nil && !os.IsNotExist(err) {
		return 0, false, fmt.Errorf("failed to read sessions directory: %w", err)
	}

	sessionDirs := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			sessionDirs = append(sessionDirs, entry.Name())
		}
	}

	if len(sessionDirs) == 0 {
		fmt.Println("  (no saved sessions found)")
		return 0, false, nil
	}

	fmt.Printf("Found %d session(s):\n", len(sessionDirs))
	for _, name := range sessionDirs {
		fmt.Printf("  - %s\n", name)
	}

	if cleanDryRun {
		return 0, false, nil
	}

	if !cleanForce {
		if !confirmYN("\nDelete all session data? [y/N]: ") {
			fmt.Println("Cancelled.")
			return 0, true, nil
		}
	}

	cleaned := 0
	for _, name := range sessionDirs {
		sessionPath := filepath.Join(sessionsDir, name)
		fmt.Printf("Deleting session %s...\n", name)
		if err := os.RemoveAll(sessionPath); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Failed to delete %s: %v\n", name, err)
		} else {
			cleaned++
		}
	}

	return cleaned, false, nil
}

// cleanOrphanedResources finds and removes orphaned veths and nft rules.
// Returns (count cleaned, was cancelled).
func cleanOrphanedResources() (int, bool) {
	fmt.Println("\nScanning for orphaned resources...")

	orphans, err := cleanup.DetectAll()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Failed to detect orphans: %v\n", err)
		return 0, false
	}

	// Drop chains included (#696): omitting them made coi clean --orphans report
	// "no orphaned resources found" when they were the only leak class.
	totalOrphans := len(orphans.Veths) + len(orphans.NftRules) + len(orphans.NFTMonitorRules) + len(orphans.IptablesBridgeRules) + len(orphans.DropChains)

	if totalOrphans == 0 {
		fmt.Println("  (no orphaned resources found)")
		return 0, false
	}

	printOrphanedResources(orphans)

	if cleanDryRun {
		return 0, false
	}

	if !cleanForce {
		if !confirmYN("\nClean up orphaned resources? [y/N]: ") {
			fmt.Println("Cancelled.")
			return 0, true
		}
	}

	return doCleanOrphanedResources(orphans), false
}

// printOrphanedResources prints the list of orphaned resources found.
func printOrphanedResources(orphans *cleanup.OrphanedResources) {
	totalOrphans := len(orphans.Veths) + len(orphans.NftRules) + len(orphans.DropChains) +
		len(orphans.NFTMonitorRules) + len(orphans.IptablesBridgeRules)
	fmt.Printf("Found %d orphaned resource(s):\n", totalOrphans)

	if len(orphans.Veths) > 0 {
		fmt.Printf("  Orphaned veth interfaces (%d):\n", len(orphans.Veths))
		for _, veth := range orphans.Veths {
			fmt.Printf("    - %s\n", veth)
		}
	}

	if len(orphans.NftRules) > 0 {
		fmt.Printf("  Orphaned nft rules (%d):\n", len(orphans.NftRules))
		for _, rule := range orphans.NftRules {
			fmt.Printf("    - %s\n", rule)
		}
	}

	if len(orphans.DropChains) > 0 {
		fmt.Printf("  Orphaned drop chains (%d):\n", len(orphans.DropChains))
		for _, name := range orphans.DropChains {
			fmt.Printf("    - %s\n", name)
		}
	}

	if len(orphans.NFTMonitorRules) > 0 {
		fmt.Printf("  Orphaned nft monitoring rules (%d):\n", len(orphans.NFTMonitorRules))
		shown := 0
		for _, handle := range orphans.NFTMonitorRules {
			if shown < 10 {
				fmt.Printf("    - handle %s\n", handle)
				shown++
			}
		}
		if len(orphans.NFTMonitorRules) > 10 {
			fmt.Printf("    ... and %d more\n", len(orphans.NFTMonitorRules)-10)
		}
	}

	if len(orphans.IptablesBridgeRules) > 0 {
		fmt.Printf("  Orphaned iptables bridge rules (%d):\n", len(orphans.IptablesBridgeRules))
		for _, rule := range orphans.IptablesBridgeRules {
			fmt.Printf("    - %s\n", rule)
		}
	}
}

// doCleanOrphanedResources performs the actual cleanup of orphaned resources.
func doCleanOrphanedResources(orphans *cleanup.OrphanedResources) int {
	cleaned := 0
	logger := func(msg string) {
		fmt.Println(msg)
	}

	if len(orphans.Veths) > 0 {
		vethsCleaned, _ := cleanup.CleanupOrphanedVeths(orphans.Veths, logger)
		cleaned += vethsCleaned
	}

	if len(orphans.NftRules) > 0 {
		rulesCleaned, _ := cleanup.CleanupOrphanedNftRules(orphans.NftRules, logger)
		cleaned += rulesCleaned
	}

	if len(orphans.DropChains) > 0 {
		dropChainsCleaned, _ := cleanup.CleanupOrphanedDropChains(orphans.DropChains, logger)
		cleaned += dropChainsCleaned
	}

	if len(orphans.NFTMonitorRules) > 0 {
		nftRulesCleaned, _ := cleanup.CleanupOrphanedNFTMonitorRules(orphans.NFTMonitorRules, logger)
		cleaned += nftRulesCleaned
	}

	if len(orphans.IptablesBridgeRules) > 0 {
		iptablesCleaned, _ := cleanup.CleanupOrphanedIptablesBridgeRules(orphans.IptablesBridgeRules, logger)
		cleaned += iptablesCleaned
	}

	return cleaned
}

// cleanUnreferencedPools detects Coi containers in storage pools that are not
// referenced by any profile loaded in the current context, and offers to remove
// the stopped ones. The pool itself is never deleted. A container Incus does
// not report as stopped (running, frozen or any other state) is never deleted,
// whatever the flags: it is kept and counted, like on the other clean steps.
// Containers that persistent maps to true are kept unless --include-persistent.
//
// "Coi containers" are identified by name prefix (the configured container
// prefix, default "coi-") AND verified via the container's expanded_devices
// root pool.
//
// Returns (count cleaned, was cancelled, error).
func (a *App) cleanUnreferencedPools(persistent map[string]bool) (int, bool, error) {
	fmt.Println("\nScanning storage pools for unreferenced Coi containers...")

	// Build referenced pool set from the loaded config + profiles.
	referenced := a.referencedPoolSet()

	// List all pools known to Incus.
	pools, err := container.ListStoragePools()
	if err != nil {
		return 0, false, fmt.Errorf("failed to list storage pools: %w", err)
	}

	// Resolve the Incus default pool name so an empty referenced entry
	// (meaning "use Incus default") matches the right pool.
	defaultPool := incusDefaultPool()

	// List all containers across all pools — one Incus call.
	allContainers, err := listAllContainersWithPool()
	if err != nil {
		return 0, false, fmt.Errorf("failed to list containers: %w", err)
	}

	prefix := session.GetContainerPrefix()

	type poolPlan struct {
		pool       string
		containers []string
	}
	var plans []poolPlan
	kept := 0
	protected := 0
	notStopped := keptNotStopped{states: map[string]bool{}}

	for _, p := range pools {
		// Skip pools the user's loaded config references.
		if referenced[p.Name] {
			continue
		}
		if p.Name == defaultPool && referenced[""] {
			// "use Incus default" referenced — skip the actual default pool.
			continue
		}

		var coiContainers []string
		for _, c := range allContainers {
			if c.Pool != p.Name {
				continue
			}
			if !strings.HasPrefix(c.Name, prefix) {
				continue
			}
			// Only a confirmed stopped container may be deleted. A running
			// or frozen one is kept whatever the flags — and before the
			// protection and persistence checks, so their remedies
			// (unprotect, --include-persistent) are not promised for a
			// container this step can never delete.
			if !container.StatusIsStopped(c.Status) {
				notStopped.add(c.Status)
				continue
			}
			if c.Protected {
				protected++
				continue
			}
			if persistent[c.Name] && !cleanIncludePersistent {
				kept++
				continue
			}
			coiContainers = append(coiContainers, c.Name)
		}

		if len(coiContainers) == 0 {
			continue
		}
		plans = append(plans, poolPlan{pool: p.Name, containers: coiContainers})
	}

	if len(plans) == 0 {
		if kept > 0 || protected > 0 || notStopped.live > 0 || notStopped.other > 0 {
			fmt.Println("  (no Coi containers to delete in unreferenced pools)")
		} else {
			fmt.Println("  (no unreferenced pools contain Coi containers)")
		}
		printKeptPersistent(kept, "persistent container(s) in unreferenced pools")
		printKeptProtected(protected)
		notStopped.print()
		return 0, false, nil
	}

	// Print the loud cross-project warning once, then per-pool details.
	fmt.Println()
	fmt.Println("WARNING: these pools may still be referenced by profiles in other")
	fmt.Println("projects on this machine that Coi cannot see right now. Cleaning")
	fmt.Println("them will affect any project whose profile points here.")
	fmt.Println()

	for _, plan := range plans {
		fmt.Printf("Pool %q is not referenced by any profile loaded in this directory.\n", plan.pool)
		fmt.Printf("  Coi containers in %q (%d):\n", plan.pool, len(plan.containers))
		for _, name := range plan.containers {
			if persistent[name] {
				fmt.Printf("    - %s (persistent)\n", name)
			} else {
				fmt.Printf("    - %s\n", name)
			}
		}
		fmt.Println()
	}
	printKeptPersistent(kept, "persistent container(s) in unreferenced pools")
	printKeptProtected(protected)

	if cleanDryRun {
		notStopped.print()
		return 0, false, nil
	}

	if !cleanForce {
		if !confirmYN("Delete these containers? [y/N]: ") {
			notStopped.print()
			fmt.Println("Cancelled.")
			return 0, true, nil
		}
	}

	listedUUID := make(map[string]string, len(allContainers))
	for _, c := range allContainers {
		listedUUID[c.Name] = c.UUID
	}
	cleaned := 0
	for _, plan := range plans {
		for _, name := range plan.containers {
			// The listing may be old (the prompt can take any time): delete
			// only under the launch, cleanup and publish locks, and only
			// when the state read again under them is still the same
			// stopped instance. A container the re-check found not stopped
			// joins the kept counts printed below.
			release, ok, liveStatus := lockStillStopped(name, listedUUID[name])
			if !ok {
				if liveStatus != "" {
					notStopped.add(liveStatus)
				}
				continue
			}
			fmt.Printf("Deleting container %s (pool %s)...\n", name, plan.pool)
			// The re-check confirmed the container is stopped, so it reports
			// no IP: reclaim the name-keyed coi6-<name> block and leave the
			// IP-keyed rules to the orphan sweep, as the default step does.
			cleanupContainerFirewall(name, "")
			mgr := container.NewManager(name)
			if err := mgr.Delete(true); err != nil {
				release()
				fmt.Fprintf(os.Stderr, "Warning: Failed to delete %s: %v\n", name, err)
				continue
			}
			cleaned++
			release()
		}
	}
	// Printed after the deletes so the counts include the containers the
	// re-check kept.
	notStopped.print()

	return cleaned, false, nil
}

// referencedPoolSet returns the set of storage pool names referenced by the
// loaded global [container] section and any loaded profile's [container]
// section. Profiles that leave storage_pool empty inherit the global value
// at ApplyProfile time and are already covered by the global entry —
// including "" for them would make clean --pools treat the Incus default
// pool as referenced even when the effective pool is a non-empty global
// cfg.Container.StoragePool. The empty string ("") is only present when
// the global entry itself is empty (meaning "use Incus default pool").
func (a *App) referencedPoolSet() map[string]bool {
	set := map[string]bool{}
	if a.cfg == nil {
		return set
	}
	set[a.cfg.Container.StoragePool] = true
	for _, profile := range a.cfg.Profiles {
		if profile.Container.StoragePool != "" {
			set[profile.Container.StoragePool] = true
		}
	}
	return set
}

// incusDefaultPool returns the name of the storage pool used by the Incus
// "default" profile's root device, or "" if it cannot be determined.
func incusDefaultPool() string {
	out, err := container.IncusOutput("profile", "show", "default")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "pool:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "pool:"))
		}
	}
	return ""
}

// containerWithPool is a minimal projection of an Incus container used for
// pool-aware cleanup planning.
type containerWithPool struct {
	Name string
	// Status is the Incus status at listing time: only a stopped container
	// is ever deleted (see cleanUnreferencedPools).
	Status string
	// UUID is the instance's volatile.uuid at listing time, for the state
	// re-check before the delete (lockStillStopped). "" when Incus reports
	// none.
	UUID string
	Pool string
	// Protected is Incus' expanded security.protection.delete: --pools
	// skips these at listing time, not just before the delete.
	Protected bool
}

// listAllContainersWithPool lists every container known to Incus along with
// the storage pool of its root device. Uses a single `incus list --format=json`
// call.
func listAllContainersWithPool() ([]containerWithPool, error) {
	out, err := container.IncusOutput("list", "--format=json")
	if err != nil {
		return nil, err
	}
	var raw []map[string]interface{}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("failed to parse container list: %w", err)
	}
	result := make([]containerWithPool, 0, len(raw))
	for _, c := range raw {
		name, _ := c["name"].(string)
		if name == "" {
			continue
		}
		status, _ := c["status"].(string)
		config, _ := c["config"].(map[string]interface{})
		uuid, _ := config[uuidConfigKey].(string)
		expanded, _ := c["expanded_config"].(map[string]interface{})
		result = append(result, containerWithPool{
			Name:      name,
			Status:    status,
			UUID:      uuid,
			Pool:      extractRootPool(c),
			Protected: container.DeleteProtectedFromConfig(expanded),
		})
	}
	return result, nil
}
