package container

import (
	"context"
	"errors"
	"fmt"
	"strconv"
)

// incusDeleteProtectionConfigKey is Incus' own delete-protection key. coi
// sets it on delete-protected containers so a delete from outside coi (`incus
// delete`, an orchestrator) is refused by Incus itself. Incus enforces it
// only at delete time — `incus delete --force` stops the instance before it
// refuses — so coi pre-checks this key before its own stop-then-delete paths
// (see DeleteProtected).
const incusDeleteProtectionConfigKey = "security.protection.delete"

// persistentConfigKey records whether the session keeps the container
// ("true"/"false"), so `coi list` shows the mode without reading saved
// sessions.
const persistentConfigKey = "user.coi.persistent"

// deleteProtectionConfigKey marks a container protected from deletion by
// coi's [container] delete_protection ("true"), alongside Incus' own
// security.protection.delete. The coi marker tells protected containers set
// by coi from ones protected by hand; `coi list` reads Incus' own key.
const deleteProtectionConfigKey = "user.coi.delete_protection"

// SetPersistent records whether the container is kept after its session
// ends. Persistent launches set it, and `coi persist` sets it while a
// session runs.
func SetPersistent(ctx context.Context, containerName string, on bool) error {
	_, err := ConfigSetIfChanged(ctx, containerName, persistentConfigKey, strconv.FormatBool(on))
	return err
}

// setPersistentMark writes the persistence key as given; "" unsets it. The
// error carries Incus's message and matches its sentinel.
func setPersistentMark(ctx context.Context, containerName, value string) error {
	return IncusExecQuietContext(ctx, "config", "set", containerName, persistentConfigKey+"="+value)
}

// MarkPersistent marks the container kept with one unconditional write and
// no read first: for callers whose listing already showed the key absent,
// a read would be one more Incus process per container and could never
// skip the write.
func MarkPersistent(ctx context.Context, containerName string) error {
	return ConfigSet(ctx, containerName, persistentConfigKey, "true")
}

// IsPersistent reports whether the container's persistence key is "true",
// so session ends and later launches read it instead of trusting the
// persistence decided at launch. The read always goes to Incus, never the
// launch cache: `coi persist` runs in another process, and a stale "false"
// would delete a kept container. A container that does not exist is not
// marked; any other failed read returns an error naming the container, so
// no caller can mistake an unreadable mark for an unmarked one and delete a
// kept container.
func IsPersistent(ctx context.Context, containerName string) (bool, error) {
	v, err := ConfigGetUncached(ctx, containerName, persistentConfigKey)
	if err != nil {
		if errors.Is(err, ErrContainerNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("cannot read the persistent mark of container %s: %w", containerName, err)
	}
	return v == "true", nil
}

// SetDeleteProtection turns delete protection on or off for a container:
// Incus' own key plus the coi marker, as one unit, stopping at the first
// error. The coi marker alone protects nothing — only the Incus key makes
// Incus refuse the delete. On writes only what differs; off unsets both.
func SetDeleteProtection(ctx context.Context, containerName string, on bool) error {
	if on {
		if _, err := ConfigSetIfChanged(ctx, containerName, incusDeleteProtectionConfigKey, "true"); err != nil {
			return err
		}
		_, err := ConfigSetIfChanged(ctx, containerName, deleteProtectionConfigKey, "true")
		return err
	}
	if err := ConfigUnsetIfSet(ctx, containerName, incusDeleteProtectionConfigKey); err != nil {
		return fmt.Errorf("failed to clear %s: %w", incusDeleteProtectionConfigKey, err)
	}
	if err := ConfigUnsetIfSet(ctx, containerName, deleteProtectionConfigKey); err != nil {
		return fmt.Errorf("failed to clear %s: %w", deleteProtectionConfigKey, err)
	}
	return nil
}

// ProtectionInitConfig returns the persistence and delete-protection keys
// in the `key=value` format `incus init -c` takes, so a fresh container
// carries them from creation. The protection pair rides only when protect
// is on.
func ProtectionInitConfig(persistent, protect bool) []string {
	config := []string{persistentConfigKey + "=" + strconv.FormatBool(persistent)}
	if protect {
		config = append(config,
			incusDeleteProtectionConfigKey+"=true",
			deleteProtectionConfigKey+"=true")
	}
	return config
}

// ProtectionClearConfig returns the delete-protection and persistence keys
// set to false, in the `key=value` format `incus copy -c` takes. A copy
// inherits the original's instance config, so only an explicit false
// overrides a key the original carries.
func ProtectionClearConfig() []string {
	return []string{
		incusDeleteProtectionConfigKey + "=false",
		deleteProtectionConfigKey + "=false",
		persistentConfigKey + "=false",
	}
}

// ListContainerPersistence lists container names and statuses with the
// persistence key in ContainerStatus.KeyValue: "true", "false", or "" when
// the container predates the key.
func ListContainerPersistence(ctx context.Context, filter string) ([]ContainerStatus, error) {
	return ListContainerStatusesKeyContext(ctx, filter, persistentConfigKey)
}

// PersistentFromConfig reads the persistence key from one parsed
// `incus list --format=json` entry's config. set is false when the entry
// carries no persistence key.
func PersistentFromConfig(config map[string]any) (persistent, set bool) {
	v, set := config[persistentConfigKey].(string)
	return v == "true", set
}

// DeleteProtectedFromConfig reads delete protection from one parsed
// `incus list --format=json` entry's expanded config, so a key set through
// an Incus profile counts too.
func DeleteProtectedFromConfig(expanded map[string]any) bool {
	v, _ := expanded[incusDeleteProtectionConfigKey].(string)
	return v == "true"
}

// DeleteProtected reports whether the container is protected from deletion,
// read from the expanded config so a key set through an Incus profile counts
// too. A failed lookup reports false: Incus still refuses the delete itself,
// so callers keep their normal path when this cannot answer.
func DeleteProtected(ctx context.Context, containerName string) bool {
	v, err := ConfigGetExpanded(ctx, containerName, incusDeleteProtectionConfigKey)
	return err == nil && v == "true"
}

// DeleteProtectedLocal is DeleteProtected on the instance-local key only,
// answered from the config read the launch cache already holds: the reuse
// reconcile uses it so a launch without delete_protection pays no extra
// Incus call. A key set only through an Incus profile is invisible here —
// the delete paths read the expanded config and still guard those.
func DeleteProtectedLocal(ctx context.Context, containerName string) bool {
	v, err := ConfigGet(ctx, containerName, incusDeleteProtectionConfigKey)
	return err == nil && v == "true"
}

// UnprotectRemedy is the one override command every delete-protection message
// names, so the remedy cannot drift from what `coi container unprotect`
// actually provides.
func UnprotectRemedy(containerName string) string {
	return fmt.Sprintf("coi container unprotect %s", containerName)
}

// DeleteProtectedRefusal is the one message every coi delete path prints
// when it refuses to delete a protected container; it names the override
// command.
func DeleteProtectedRefusal(containerName string) string {
	return fmt.Sprintf("container %s is delete-protected ([container] delete_protection); not deleted. To delete it: %s, then run the command again.", containerName, UnprotectRemedy(containerName))
}
