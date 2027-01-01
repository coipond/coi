package session

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/coipond/coi/internal/container"
)

// worktreeGCEnvConfigKey records (comma-separated) which environment.* keys
// coi set so git skips reflog expiry in a container that mounts sibling
// worktree admin dirs read-only. Kept separate from toolEnvMarkerKey and
// gitIdentityEnvMarkerKey so no reconciler unsets another's keys.
const worktreeGCEnvConfigKey = "user.coi.worktree_gc_env_keys"

// The two git settings that make `git gc` skip reflog expiry entirely
// (builtin/gc.c: run_expires returns at once when both are "never", git
// 2.43.0:159-161, 2.53.0:189-191). A container with a read-only sibling
// admin dir needs them: expiring reflogs fails on every sibling there, and
// git before 2.51 then stops gc before its repack, so loose objects would
// grow until a gc runs on the host.
const (
	gcReflogExpireKey            = "gc.reflogExpire"
	gcReflogExpireUnreachableKey = "gc.reflogExpireUnreachable"
)

// worktreeGCEnv is the GIT_CONFIG_* set that carries the two keys. The five
// variables are always written and removed as one unit: a GIT_CONFIG_COUNT
// without matching KEY_n/VALUE_n pairs makes every git command fail.
func worktreeGCEnv() map[string]string {
	return map[string]string{
		"GIT_CONFIG_COUNT":   "2",
		"GIT_CONFIG_KEY_0":   gcReflogExpireKey,
		"GIT_CONFIG_VALUE_0": "never",
		"GIT_CONFIG_KEY_1":   gcReflogExpireUnreachableKey,
		"GIT_CONFIG_VALUE_1": "never",
	}
}

// siblingAdminDirMounted reports whether the container's own devices include
// a read-only whole-dir mount of a sibling worktree admin dir: a read-only
// disk at <common>/worktrees/<name> carrying the sink device name coi gives
// such a mount. The decision comes from the container's actual devices, not
// the host layout: a reused container keeps the mounts its last session
// made, and only its devices are true.
func siblingAdminDirMounted(disks map[string]container.DiskDevice) bool {
	common, ok := disks["git-worktree-common"]
	if !ok {
		return false
	}
	for name, d := range disks {
		if !d.Readonly {
			continue // the rw parent pins of the per-file layout mount the same paths
		}
		rel, err := filepath.Rel(common.Path, d.Path)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		// Exactly one segment below worktrees/: the per-file sinks
		// (worktrees/<name>/config.worktree) and submodule dirs are deeper.
		rest, ok := strings.CutPrefix(rel, "worktrees/")
		if !ok || rest == "" || strings.Contains(rest, "/") {
			continue
		}
		if name == commonDirDeviceName(rel) {
			return true
		}
	}
	return false
}

// foreignCountWarning is logged when a GIT_CONFIG_COUNT owned outside coi
// blocks the write — from the device-PATCH fold and from ApplyWorktreeGCEnv,
// which share the rule.
var foreignCountWarning = fmt.Sprintf(
	"Warning: environment.GIT_CONFIG_COUNT is set outside coi, so coi left the git config env alone: git keeps expiring %s and %s in this container",
	gcReflogExpireKey, gcReflogExpireUnreachableKey)

// worktreeGCEnvPatchConfig is the fold of worktreeGCEnv into the device
// PATCH: given the GET that precedes the PATCH and the devices the batch is
// about to add, it returns the config keys to send with them and whether the
// fold reached a final decision (then ApplyWorktreeGCEnv has nothing left to
// check). Only the set case rides on the PATCH: clearing the keys, a sibling
// gone, stays ApplyWorktreeGCEnv's, right after the start. The foreign-count
// rule is the same here: without our marker, a GIT_CONFIG_COUNT from elsewhere
// licenses no write.
func worktreeGCEnvPatchConfig(info *container.PatchConfigInfo, adding map[string]container.DiskMount, logger func(string)) (map[string]string, bool) {
	disks := make(map[string]container.DiskDevice, len(info.Devices)+len(adding))
	for name, dev := range info.Devices {
		if dev["type"] != "disk" {
			continue
		}
		disks[name] = container.DiskDevice{
			Source:   dev["source"],
			Path:     dev["path"],
			Shift:    dev["shift"] == "true",
			Readonly: dev["readonly"] == "true",
		}
	}
	for name, d := range adding {
		disks[name] = container.DiskDevice{Source: d.Source, Path: d.Path, Shift: d.Shift, Readonly: d.Readonly}
	}
	if !siblingAdminDirMounted(disks) {
		return nil, false
	}
	marker := info.Config[worktreeGCEnvConfigKey]
	if marker == "" && info.ExpandedConfig["environment.GIT_CONFIG_COUNT"] != "" {
		logger(foreignCountWarning)
		return nil, true
	}
	plan := planContainerEnv(marker, worktreeGCEnv())
	if len(plan.unset) > 0 {
		// A marker naming keys outside the gc set: unsetting rides on no
		// PATCH (null values untested), so let the reconciler do it.
		return nil, false
	}
	set := make(map[string]string, len(plan.set)+1)
	for k, v := range plan.set {
		set["environment."+k] = v
	}
	set[worktreeGCEnvConfigKey] = plan.marker
	for k, v := range set {
		if info.Config[k] != v {
			return set, true
		}
	}
	return nil, true // already exactly right: nothing to fold
}

// ApplyWorktreeGCEnv keeps the reflog-expiry keys as container-level
// environment.* config in sync with the container's devices: set while it
// mounts a sibling worktree admin dir read-only, cleared while it does not
// (a reused container whose siblings were removed or opted out). Incus
// injects the keys into every exec, so they reach the tmux session, a
// `coi run` command and an external `coi container exec` alike, and they
// beat a repo or user config for these keys. Non-fatal, like the identity
// and tool env reconcilers it runs beside.
func ApplyWorktreeGCEnv(ctx context.Context, containerName string, logger func(string)) {
	disks, err := container.NewManager(containerName).DiskDevices()
	if err != nil {
		logger(fmt.Sprintf("Warning: failed to read container devices for the git gc settings: %v", err))
		return
	}
	prevMarker, _ := container.ConfigGet(ctx, containerName, worktreeGCEnvConfigKey)
	var desired map[string]string
	if siblingAdminDirMounted(disks) {
		desired = worktreeGCEnv()
		// A GIT_CONFIG_COUNT the container carries from elsewhere (an Incus
		// profile, a hand-set key) belongs to its owner: replacing it would
		// silently drop their entries. Only our own marker licenses the write.
		if prevMarker == "" {
			foreign, _ := container.ConfigGetExpanded(ctx, containerName, "environment.GIT_CONFIG_COUNT")
			if foreign != "" {
				logger(foreignCountWarning)
				return
			}
		}
	}
	plan := planContainerEnv(prevMarker, desired)
	if err := applyContainerEnvPlan(ctx, containerName, worktreeGCEnvConfigKey, prevMarker, plan); err != nil {
		logger(fmt.Sprintf("Warning: failed to set git gc env: %v", err))
	}
}

// MergeWorktreeGCEnv adds coi's two entries to a per-exec env that already
// carries a GIT_CONFIG_COUNT: an exec-level variable replaces the
// container-level one, so without the merge the forwarded entries and coi's
// would crowd each other out. coi's entries go at the indexes after the
// env's own. A count that is not a number is left alone: git reports it
// itself, and half a set would break every git command. The merge trusts the
// marker, so a failed ApplyWorktreeGCEnv write never produces half a set.
func MergeWorktreeGCEnv(ctx context.Context, containerName string, env map[string]string) {
	raw, ok := env["GIT_CONFIG_COUNT"]
	if !ok {
		return
	}
	marker, err := container.ConfigGet(ctx, containerName, worktreeGCEnvConfigKey)
	if err != nil || marker == "" {
		return
	}
	n := 0
	if s := strings.TrimSpace(raw); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 {
			return
		}
		n = v
	}
	env["GIT_CONFIG_COUNT"] = strconv.Itoa(n + 2)
	env[fmt.Sprintf("GIT_CONFIG_KEY_%d", n)] = gcReflogExpireKey
	env[fmt.Sprintf("GIT_CONFIG_VALUE_%d", n)] = "never"
	env[fmt.Sprintf("GIT_CONFIG_KEY_%d", n+1)] = gcReflogExpireUnreachableKey
	env[fmt.Sprintf("GIT_CONFIG_VALUE_%d", n+1)] = "never"
}
