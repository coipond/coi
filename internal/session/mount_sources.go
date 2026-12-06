package session

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/coipond/coi/internal/container"
)

// RecordMountSources stores on the container the resolved host path of each
// [[mounts]] device, so a later start can refuse a source that now resolves to
// a different directory (Incus follows symlinks in a source at mount time).
// No-op without mounts.
func RecordMountSources(containerName string, mounts []MountEntry) error {
	if len(mounts) == 0 {
		return nil
	}
	resolved := make(map[string]string, len(mounts))
	for _, m := range mounts {
		resolved[m.DeviceName] = realPath(m.HostPath)
	}
	data, err := json.Marshal(resolved)
	if err != nil {
		return fmt.Errorf("failed to encode mount sources: %w", err)
	}
	if err := container.ConfigSet(context.Background(), containerName, container.MountSourcesConfigKey, string(data)); err != nil {
		return fmt.Errorf("failed to record mount sources: %w", err)
	}
	return nil
}

// RefuseMovedMountSources returns an error when an attached [[mounts]] device's
// source now resolves to a different directory than RecordMountSources
// recorded. A container without the record (created by an older coi) is not
// checked. Call it before starting a stopped container.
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
	attached, err := container.DiskDeviceSourceByName(containerName)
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
func movedMountSources(recorded, attached map[string]string) []string {
	names := make([]string, 0, len(recorded))
	for name := range recorded {
		names = append(names, name)
	}
	sort.Strings(names)
	var moved []string
	for _, name := range names {
		src, ok := attached[name]
		if !ok {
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
