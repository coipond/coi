package session

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/coipond/coi/internal/container"
)

// MountSourcesInitConfig is the `key=value` that records on the container, at
// init, the resolved host path of each [[mounts]] device, so a later start can
// refuse a source that now resolves to a different directory (Incus follows
// symlinks in a source at mount time). "" without mounts. Resolving before the
// source dir is created gives the same path: realPath resolves the deepest
// existing ancestor and re-appends the rest.
func MountSourcesInitConfig(mountConfig *MountConfig) string {
	if mountConfig == nil || len(mountConfig.Mounts) == 0 {
		return ""
	}
	resolved := make(map[string]string, len(mountConfig.Mounts))
	for _, m := range mountConfig.Mounts {
		resolved[m.DeviceName] = realPath(m.HostPath)
	}
	data, _ := json.Marshal(resolved) // a map[string]string always encodes
	return container.MountSourcesConfigKey + "=" + string(data)
}

// RefuseMovedMountSources returns an error when an attached [[mounts]] device's
// source now resolves to a different directory than MountSourcesInitConfig
// recorded. A container without the record (created by an older coi) is not
// checked. Call it before starting a stopped container, and before attaching
// to a running one (Incus may have started it without coi).
func RefuseMovedMountSources(containerName, remedy string) error {
	raw, err := container.ConfigGet(context.Background(), containerName, container.MountSourcesConfigKey)
	if err != nil {
		return fmt.Errorf("could not read the recorded mount sources of container %s: %w", containerName, err)
	}
	if raw == "" {
		return nil
	}
	var recorded map[string]string
	if err := json.Unmarshal([]byte(raw), &recorded); err != nil {
		return fmt.Errorf("container %s has an unreadable %s (%v); %s", containerName, container.MountSourcesConfigKey, err, remedy)
	}
	attached, err := container.InstanceDevices(containerName)
	if err != nil {
		return fmt.Errorf("could not check the mount sources of container %s: %w", containerName, err)
	}
	if moved := movedMountSources(recorded, attached); len(moved) > 0 {
		return fmt.Errorf("container %s: mount source now resolves to a different directory than when it was added: %s; %s",
			containerName, strings.Join(moved, "; "), remedy)
	}
	return nil
}

// movedMountSources describes each recorded device that is still attached and
// whose source no longer resolves to the recorded path, in device-name order.
func movedMountSources(recorded map[string]string, attached map[string]map[string]string) []string {
	names := make([]string, 0, len(recorded))
	for name := range recorded {
		names = append(names, name)
	}
	sort.Strings(names)
	var moved []string
	for _, name := range names {
		src := strings.TrimSpace(attached[name]["source"])
		if src == "" {
			continue
		}
		if now := realPath(src); now != recorded[name] {
			moved = append(moved, fmt.Sprintf("device %s (%s resolves to %s, was %s)", name, src, now, recorded[name]))
		}
	}
	return moved
}

// MountSourcesRemedy is the RefuseMovedMountSources remedy. A normal launch can
// re-create the container; an explicit --container or `coi container start`
// names one the user manages.
func MountSourcesRemedy(containerName string, explicit bool) string {
	if explicit {
		return fmt.Sprintf("point the path back, or remove the device (incus config device remove %s <device>)", containerName)
	}
	return fmt.Sprintf("point the path back, or re-create the container (coi kill %s, then launch again)", containerName)
}

// runningMountSourcesRemedy is MountSourcesRemedy for a running container,
// whose mounts change only on its next start.
func runningMountSourcesRemedy(containerName string, explicit bool) string {
	return fmt.Sprintf("stop it (coi container stop %s), then %s", containerName, MountSourcesRemedy(containerName, explicit))
}
