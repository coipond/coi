package container

import (
	"context"
	"fmt"
)

// IncusDeleteProtectionConfigKey is Incus' own delete-protection key. coi
// sets it on delete-protected containers so a delete from outside coi (`incus
// delete`, an orchestrator) is refused by Incus itself. Incus enforces it
// only at delete time — `incus delete --force` stops the instance before it
// refuses — so coi pre-checks this key before its own stop-then-delete paths
// (see DeleteProtected).
const IncusDeleteProtectionConfigKey = "security.protection.delete"

// DeleteProtected reports whether the container is protected from deletion,
// read from the expanded config so a key set through an Incus profile counts
// too. A failed lookup reports false: Incus still refuses the delete itself,
// so callers keep their normal path when this cannot answer.
func DeleteProtected(ctx context.Context, containerName string) bool {
	v, err := ConfigGetExpanded(ctx, containerName, IncusDeleteProtectionConfigKey)
	return err == nil && v == "true"
}

// DeleteProtectedLocal is DeleteProtected on the instance-local key only,
// answered from the config read the launch cache already holds: the reuse
// reconcile uses it so a launch without delete_protection pays no extra
// Incus call. A key set only through an Incus profile is invisible here —
// the delete paths read the expanded config and still guard those.
func DeleteProtectedLocal(ctx context.Context, containerName string) bool {
	v, err := ConfigGet(ctx, containerName, IncusDeleteProtectionConfigKey)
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
