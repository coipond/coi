package container

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// mountPointsTimeout bounds the read in MountPoints.
const mountPointsTimeout = 10 * time.Second

// mountPathUnescaper undoes the escapes of a path in mountinfo (proc(5)).
var mountPathUnescaper = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// MountPoints returns the paths in the container that something is mounted on.
// Incus reads the file itself, so this runs no program of the container and
// also works while it is frozen.
func MountPoints(ctx context.Context, containerName string) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, mountPointsTimeout)
	defer cancel()
	output, err := IncusOutputContext(ctx, "file", "pull", containerName+"/proc/1/mountinfo", "-")
	if err != nil {
		return nil, fmt.Errorf("read the mounts of %s: %w", containerName, err)
	}
	points := map[string]bool{}
	for line := range strings.Lines(output) {
		// ID, parent ID, device, root, mount point, ...
		if fields := strings.Fields(line); len(fields) > 4 {
			points[mountPathUnescaper.Replace(fields[4])] = true
		}
	}
	return points, nil
}
