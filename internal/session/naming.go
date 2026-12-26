package session

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/coipond/coi/internal/container"
)

// GetContainerPrefix returns the container prefix to use.
// Checks COI_CONTAINER_PREFIX environment variable first, defaults to "coi-".
// This allows tests to use a different prefix (e.g., "coi-test-") to avoid
// interfering with user's active sessions.
func GetContainerPrefix() string {
	if prefix := os.Getenv("COI_CONTAINER_PREFIX"); prefix != "" {
		return prefix
	}
	return "coi-"
}

// ContainerPattern returns a name regex that matches only containers whose
// name starts with the container prefix.
func ContainerPattern() string {
	return "^" + regexp.QuoteMeta(GetContainerPrefix())
}

// Identity returns the string every session-scoped resource is keyed on: the
// configured `[container] session_name` (namespaced so a name can never
// collide with a real path) when set, else the workspace's absolute path.
// A session name decouples the session from where its workspace lives — the
// same name resolves to the same container, slots, ports, and saved-session
// store from any workspace location.
func Identity(workspacePath, sessionName string) string {
	if sessionName != "" {
		return "session-name:" + sessionName
	}
	absPath, err := filepath.Abs(workspacePath)
	if err != nil {
		absPath = workspacePath
	}
	return absPath
}

// IdentityHash returns the first 8 hex characters of the SHA256 of the
// session identity — the key embedded in container names and used to scope
// slots, ports, and saved sessions.
func IdentityHash(workspacePath, sessionName string) string {
	hash := sha256.Sum256([]byte(Identity(workspacePath, sessionName)))
	return fmt.Sprintf("%x", hash)[:8]
}

// WorkspaceHash generates a short hash from the workspace path alone —
// IdentityHash without a session name. Kept for callers that key strictly by
// location (and for pre-session_name call sites).
func WorkspaceHash(workspacePath string) string {
	return IdentityHash(workspacePath, "")
}

// ContainerName generates a container name from the session identity and slot
// Format: <prefix><identity-hash>-<slot> where prefix defaults to "coi-"
// Can be customized via COI_CONTAINER_PREFIX environment variable
func ContainerName(workspacePath, sessionName string, slot int) string {
	hash := IdentityHash(workspacePath, sessionName)
	prefix := GetContainerPrefix()
	return fmt.Sprintf("%s%s-%d", prefix, hash, slot)
}

// listSlotInstances lists the names and statuses of the identity's slot
// instances. It asks Incus for the name and status columns only (CSV), so the
// daemon skips the per-instance state fetch (network counters, processes,
// disk usage) that `--format=json` always pays for — that fetch grows with
// every container on the host and dominated launch latency. The name filter
// (slotListFilter) makes Incus return only this identity's instances; callers
// still match each name with slotNameRegexp, which stays the authority. Each
// entry's KeyValue is its persistence key. A variable so tests can stub
// Incus.
var listSlotInstances = func(workspacePath, sessionName string) ([]container.ContainerStatus, error) {
	return container.ListContainerPersistence(context.Background(), slotListFilter(workspacePath, sessionName))
}

// slotPrefix is the name prefix of the identity's slot containers:
// <prefix><identity-hash>-.
func slotPrefix(workspacePath, sessionName string) string {
	return fmt.Sprintf("%s%s-", GetContainerPrefix(), IdentityHash(workspacePath, sessionName))
}

// slotListFilter is the anchored Incus name filter for the identity's slot
// containers: ^<prefix><hash>-\d+$, the prefix regexp-quoted.
func slotListFilter(workspacePath, sessionName string) string {
	return `^` + regexp.QuoteMeta(slotPrefix(workspacePath, sessionName)) + `\d+$`
}

// slotOf returns the slot number of an instance name for the given identity
// prefix, or (0, false) when the name is not one of that identity's slots.
func slotOf(re *regexp.Regexp, name string) (int, bool) {
	m := re.FindStringSubmatch(name)
	if len(m) < 2 {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

func slotNameRegexp(workspacePath, sessionName string) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`^%s(\d+)$`, regexp.QuoteMeta(slotPrefix(workspacePath, sessionName))))
}

// usedSlots lists the slots that have an instance (in any state) for the
// identity.
func usedSlots(workspacePath, sessionName string) (map[int]bool, error) {
	instances, err := listSlotInstances(workspacePath, sessionName)
	if err != nil {
		return nil, err
	}
	re := slotNameRegexp(workspacePath, sessionName)
	used := make(map[int]bool)
	for _, c := range instances {
		if n, ok := slotOf(re, c.Name); ok {
			used[n] = true
		}
	}
	return used, nil
}

// MaxSlots is the number of parallel session slots (1..MaxSlots) that slot
// allocation hands out.
const MaxSlots = 10

// AllocateSlot finds the next available slot for a session identity
// (workspace path, or session_name when set)
// Returns the slot number (1, 2, 3, ...) or 0 if no slots available
func AllocateSlot(workspacePath, sessionName string, maxSlots int) (int, error) {
	if maxSlots == 0 {
		maxSlots = MaxSlots
	}
	used, err := usedSlots(workspacePath, sessionName)
	if err != nil {
		return 0, err
	}
	for slot := 1; slot <= maxSlots; slot++ {
		if !used[slot] {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("all %d slots are in use", maxSlots)
}

// FindReusablePersistentSlot returns the lowest slot whose container for the
// workspace exists and is STOPPED — the natural reuse target for persistent
// mode. Without this, auto-allocation treats the stopped persistent container
// as occupying its slot and silently launches a fresh container on the next
// slot (state never persists, and slots exhaust after maxSlots runs).
// Running containers are never returned: they may belong to an active
// session, and parallel invocations should keep taking fresh slots.
// Returns (0, false) when no stopped container exists or listing fails.
func FindReusablePersistentSlot(workspacePath, sessionName string, maxSlots int) (int, bool) {
	if maxSlots == 0 {
		maxSlots = MaxSlots
	}
	instances, err := listSlotInstances(workspacePath, sessionName)
	if err != nil {
		return 0, false
	}
	re := slotNameRegexp(workspacePath, sessionName)
	best := 0
	for _, c := range instances {
		if !container.StatusIsStopped(c.Status) {
			continue
		}
		if n, ok := slotOf(re, c.Name); ok && n >= 1 && n <= maxSlots {
			if best == 0 || n < best {
				best = n
			}
		}
	}
	return best, best != 0
}

// AllocateSlotFrom finds the next available slot from startSlot up to
// maxSlots, else the lowest available slot from 1 (as AllocateSlot does).
// Returns the slot number or error if no slots available
func AllocateSlotFrom(workspacePath, sessionName string, startSlot, maxSlots int) (int, error) {
	if maxSlots == 0 {
		maxSlots = MaxSlots
	}
	used, err := usedSlots(workspacePath, sessionName)
	if err != nil {
		return 0, err
	}
	for slot := startSlot; slot <= maxSlots; slot++ {
		if !used[slot] {
			return slot, nil
		}
	}
	for slot := 1; slot <= maxSlots; slot++ {
		if !used[slot] {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("all %d slots are in use", maxSlots)
}

// IsSlotAvailable checks if a specific slot is available
func IsSlotAvailable(workspacePath, sessionName string, slot int) (bool, error) {
	containerName := ContainerName(workspacePath, sessionName, slot)
	running, err := container.ContainerRunning(containerName)
	if err != nil {
		return false, err
	}
	return !running, nil
}

// containerNameRe matches the part of a container name after the prefix:
// <hex8>-<slot>. The prefix is checked separately: COI_CONTAINER_PREFIX can
// change per call, and compiling it into the pattern would mean recompiling
// the pattern per call.
var containerNameRe = regexp.MustCompile(`^([a-f0-9]{8})-(\d+)$`)

// ParseContainerName extracts workspace hash and slot from container name
// Returns (hash, slot, error)
func ParseContainerName(containerName string) (string, int, error) {
	rest, ok := strings.CutPrefix(containerName, GetContainerPrefix())
	if !ok {
		return "", 0, fmt.Errorf("invalid container name format: %s", containerName)
	}
	matches := containerNameRe.FindStringSubmatch(rest)
	if len(matches) != 3 {
		return "", 0, fmt.Errorf("invalid container name format: %s", containerName)
	}

	hash := matches[1]
	slot, err := strconv.Atoi(matches[2])
	if err != nil {
		return "", 0, fmt.Errorf("invalid slot number in container name: %s", containerName)
	}

	return hash, slot, nil
}

// IsContainerName reports whether name has the deterministic container name
// format, the one ParseContainerName parses: <prefix><hex8>-<slot>.
func IsContainerName(name string) bool {
	rest, ok := strings.CutPrefix(name, GetContainerPrefix())
	return ok && containerNameRe.MatchString(rest)
}

// ListWorkspaceSessions lists all sessions for a session identity — the
// workspace path, or session_name when set (a named session's containers are
// found from ANY workspace location)
// Returns map of slot -> container name
func ListWorkspaceSessions(workspacePath, sessionName string) (map[int]string, error) {
	hash := IdentityHash(workspacePath, sessionName)
	prefix := fmt.Sprintf("%s%s-", GetContainerPrefix(), hash)

	names, err := container.ListContainerNames("^" + regexp.QuoteMeta(prefix))
	if err != nil {
		return nil, err
	}

	sessions := make(map[int]string)
	re := regexp.MustCompile(fmt.Sprintf(`^%s(\d+)$`, regexp.QuoteMeta(prefix)))
	for _, name := range names {
		if matches := re.FindStringSubmatch(name); len(matches) > 1 {
			if slotNum, err := strconv.Atoi(matches[1]); err == nil {
				sessions[slotNum] = name
			}
		}
	}

	return sessions, nil
}
