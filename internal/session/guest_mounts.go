package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/coipond/coi/internal/container"
)

// guestMountPoints returns the container's mount points at or below dir, from
// its mount table (/proc/self/mountinfo), in one exec. User [[mounts]] and
// Incus profile disks attach before setup, so a tool's config dir can hold
// one (#1232).
func guestMountPoints(mgr container.ContainerManager, dir string) ([]string, error) {
	out, err := mgr.ExecCommand("cat /proc/self/mountinfo", container.ExecCommandOptions{Capture: true})
	if err != nil {
		return nil, err
	}
	return mountPointsUnder(out, dir), nil
}

// mountPointsUnder returns the mount points in mountinfo (the content of a
// /proc/<pid>/mountinfo) that are dir or lie below it.
func mountPointsUnder(mountinfo, dir string) []string {
	dir = filepath.Clean(dir)
	var points []string
	for _, line := range strings.Split(mountinfo, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		m := unescapeMountinfo(fields[4])
		if m == dir || strings.HasPrefix(m, dir+"/") {
			points = append(points, m)
		}
	}
	return points
}

// unescapeMountinfo decodes the octal escapes (\040 for a space, \011, \012,
// \134) the kernel writes in mountinfo paths.
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// pushSkippingMounts pushes the host directory src to dest in the container,
// owned by the session user of homeDir, but leaves every path in mounts alone:
// a saved session can hold the content of a mount under the config dir (the
// save reads the running container), and pushing it back onto a read-only
// mount fails and stops the push part way (#1232). Without a mount at or
// below dest it is one PushDirectoryWithOwner; otherwise it walks down to the
// mounts, pushing each sibling.
func pushSkippingMounts(mgr container.ContainerManager, src, dest, homeDir string, mounts []string) error {
	below := false
	for _, m := range mounts {
		if m == dest {
			return nil
		}
		if strings.HasPrefix(m, dest+"/") {
			below = true
		}
	}
	if !below {
		owner := homeFileOwner(homeDir)
		return mgr.PushDirectoryWithOwner(src, dest, owner, owner)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		s, d := filepath.Join(src, e.Name()), filepath.Join(dest, e.Name())
		switch {
		case e.IsDir():
			err = pushSkippingMounts(mgr, s, d, homeDir, mounts)
		case e.Type().IsRegular():
			if isMountPoint(d, mounts) {
				continue
			}
			err = pushHomeFile(mgr, s, d, homeDir, "")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", d, err)
		}
	}
	return nil
}

func isMountPoint(path string, mounts []string) bool {
	for _, m := range mounts {
		if m == path {
			return true
		}
	}
	return false
}
