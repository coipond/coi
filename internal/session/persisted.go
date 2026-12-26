package session

import (
	"fmt"

	"github.com/coipond/coi/internal/container"
)

// AllocateSlotPreferPersisted is AllocateSlot that first returns the lowest
// slot whose container for the identity is stopped and marked persistent
// (user.coi.persistent=true), with persisted=true, so a launch restarts a
// kept container instead of forking a fresh slot. The key
// comes from the one instance listing.
func AllocateSlotPreferPersisted(workspacePath, sessionName string, maxSlots int) (slot int, persisted bool, err error) {
	if maxSlots == 0 {
		maxSlots = MaxSlots
	}
	instances, err := listSlotInstances(workspacePath, sessionName)
	if err != nil {
		return 0, false, err
	}
	re := slotNameRegexp(workspacePath, sessionName)
	used := make(map[int]bool)
	kept := make(map[int]bool)
	for _, c := range instances {
		if n, ok := slotOf(re, c.Name); ok {
			used[n] = true
			if container.StatusIsStopped(c.Status) && c.KeyValue == "true" {
				kept[n] = true
			}
		}
	}
	for n := 1; n <= maxSlots; n++ {
		if kept[n] {
			return n, true, nil
		}
	}
	for n := 1; n <= maxSlots; n++ {
		if !used[n] {
			return n, false, nil
		}
	}
	return 0, false, fmt.Errorf("all %d slots are in use", maxSlots)
}
