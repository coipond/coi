package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"golang.org/x/sys/unix"
)

// ioctl constants for Linux 64-bit (the only platform Coi targets).
const (
	fsIOCGetFlags uintptr = 0x80086601 // _IOR('f', 1, long)
	fsIOCSetFlags uintptr = 0x40086602 // _IOW('f', 2, long)
	fsImmutableFL int     = 0x00000010 // FS_IMMUTABLE_FL
)

// ImmutableManifest records which paths had the immutable attribute applied,
// enabling crash recovery: if Coi is killed mid-session, `coi clean` can
// find the manifest and clear the bits.
type ImmutableManifest struct {
	ContainerName string   `json:"container_name"`
	Workspace     string   `json:"workspace"`
	Paths         []string `json:"paths"`
	AppliedAt     string   `json:"applied_at"`
}

// ApplyImmutable sets FS_IMMUTABLE_FL on each protected path (host-side).
// For directories, applies recursively. It saves the crash-recovery manifest
// before each path's attribute is set, so a failed save never leaves a path
// immutable: on a save failure it clears the bits it already set and returns
// nil. Returns the list of paths that were made immutable (empty if degraded).
// On non-Linux platforms, returns nil silently (immutable is Linux-only).
func ApplyImmutable(workspacePath string, protectedPaths []string, containerName string, logger func(string)) []string {
	if runtime.GOOS != "linux" {
		return nil
	}

	var applied []string
	// recorded lists every path whose set was attempted: its bits may be set,
	// and a directory may be only partly set. The on-disk manifest always lists
	// recorded plus the path about to be set, so a crash or a later failure
	// still leaves RemoveImmutable able to clear every bit this call set.
	var recorded []string
	dirs := realDirs{}

	for _, relPath := range protectedPaths {
		if err := validateRelPath(relPath); err != nil {
			logger(fmt.Sprintf("Warning: Skipping invalid protected path %q: %v", relPath, err))
			continue
		}

		hostPath := filepath.Join(workspacePath, filepath.Clean(relPath))

		// Check for symlink parents that could redirect outside workspace
		if dirs.symlinkedParent(workspacePath, relPath) != "" {
			logger(fmt.Sprintf("Warning: Skipping %s (symlink in parent path)", relPath))
			continue
		}

		info, err := os.Lstat(hostPath)
		if err != nil {
			continue // path doesn't exist, skip
		}

		// Skip symlinks
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}

		// Save the manifest before setting this path's bit. If the manifest
		// dir is unusable, nothing is set and any bits from earlier paths are
		// rolled back, so a failed save never strands an immutable path.
		if err := saveManifestForApplied(slices.Concat(recorded, []string{relPath}), workspacePath, containerName); err != nil {
			logger(fmt.Sprintf("Warning: Cannot save immutable lock manifest, so protected paths get no immutable attribute: %v", err))
			logger("  Protected paths rely on read-only bind mounts only (bypassable with root in container).")
			// Clear from the in-memory list, not the on-disk manifest: a failed
			// save can leave that file truncated, so it may not list what was
			// set.
			if clearImmutablePaths(workspacePath, recorded, logger) == 0 {
				removeImmutableManifest(containerName)
			}
			return nil
		}

		if info.IsDir() {
			err = setImmutableRecursive(hostPath)
		} else {
			err = setImmutable(hostPath)
		}

		if err != nil {
			// Graceful degradation: missing capability or unsupported filesystem
			if isImmutableUnsupported(err) {
				logger(fmt.Sprintf("Warning: Cannot set immutable attribute on protected paths: %v", err))
				logger("  Protected paths rely on read-only bind mounts only (bypassable with root in container).")
				logger("  To enable host-side immutable protection, run:")
				if exe, exeErr := os.Executable(); exeErr == nil {
					if resolved, linkErr := filepath.EvalSymlinks(exe); linkErr == nil {
						exe = resolved
					}
					logger(fmt.Sprintf("    sudo setcap cap_linux_immutable=ep %s", exe))
				} else {
					logger("    sudo setcap cap_linux_immutable=ep /path/to/coi")
				}
				// This path got no bit, so drop it from the manifest the pre-set
				// save already wrote. Earlier applied paths keep their bits and
				// stay listed.
				if len(recorded) > 0 {
					if err := saveManifestForApplied(recorded, workspacePath, containerName); err != nil {
						logger(fmt.Sprintf("Warning: Failed to update immutable lock manifest: %v", err))
					}
				} else {
					removeImmutableManifest(containerName)
				}
				return nil
			}
			logger(fmt.Sprintf("Warning: Failed to set immutable on %s: %v", relPath, err))
			// A directory can be partly set, so keep it listed for cleanup.
			recorded = append(recorded, relPath)
			continue
		}

		recorded = append(recorded, relPath)
		applied = append(applied, relPath)
	}

	return applied
}

// saveManifestForApplied persists a manifest listing the given paths.
func saveManifestForApplied(paths []string, workspacePath, containerName string) error {
	manifest := &ImmutableManifest{
		ContainerName: containerName,
		Workspace:     workspacePath,
		Paths:         paths,
		AppliedAt:     time.Now().Format(time.RFC3339),
	}
	return saveImmutableManifest(manifest)
}

// RemoveImmutable clears FS_IMMUTABLE_FL from paths listed in the manifest.
// Safe to call multiple times. Removes the manifest only if all paths were
// successfully cleared. Treats EPERM as a hard failure (to avoid stranding
// immutable files with no recovery record).
func RemoveImmutable(containerName string, logger func(string)) {
	if runtime.GOOS != "linux" {
		removeImmutableManifest(containerName)
		return
	}

	manifest := loadImmutableManifest(containerName)
	if manifest == nil {
		return
	}

	if clearImmutablePaths(manifest.Workspace, manifest.Paths, logger) == 0 {
		removeImmutableManifest(containerName)
	}
}

// clearImmutablePaths clears FS_IMMUTABLE_FL from each path under
// workspacePath and returns how many failed. A path that is gone or a symlink
// is skipped; only a filesystem that does not support the attribute
// (ENOTTY/EOPNOTSUPP) is a non-failure. EPERM means the capability is missing
// and the bits are still set, so it counts as a failure: the caller must keep
// the recovery record.
func clearImmutablePaths(workspacePath string, paths []string, logger func(string)) int {
	var failures int
	for _, relPath := range paths {
		if err := validateRelPath(relPath); err != nil {
			continue
		}

		hostPath := filepath.Join(workspacePath, filepath.Clean(relPath))

		info, err := os.Lstat(hostPath)
		if err != nil {
			continue // path gone, nothing to clear
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}

		if info.IsDir() {
			err = clearImmutableRecursive(hostPath)
		} else {
			err = clearImmutable(hostPath)
		}

		if err != nil {
			// Only treat truly unsupported filesystems (ENOTTY/EOPNOTSUPP) as
			// non-failures. EPERM means we lack the capability and the bits are
			// still set — we must NOT delete the manifest.
			if isImmutableFSUnsupported(err) {
				continue
			}
			logger(fmt.Sprintf("Warning: Failed to clear immutable on %s: %v", relPath, err))
			failures++
		}
	}
	return failures
}

// CleanStaleImmutableLocks scans ~/.coi/immutable-locks/ for manifests
// whose container no longer exists and clears their immutable bits.
// Returns the number of successfully cleaned locks.
func CleanStaleImmutableLocks(logger func(string)) int {
	dir, err := immutableManifestDir()
	if err != nil {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}

	cleaned := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		containerName := strings.TrimSuffix(entry.Name(), ".json")

		// Check if the container still exists
		if immutableContainerExists(containerName) {
			continue
		}

		// Container is gone — clear immutable bits and remove manifest
		logger(fmt.Sprintf("Cleaning stale immutable lock for %s", containerName))
		RemoveImmutable(containerName, logger)

		// Only count as cleaned if manifest was actually removed
		manifestPath := filepath.Join(dir, entry.Name())
		if _, err := os.Stat(manifestPath); os.IsNotExist(err) {
			cleaned++
		}
	}

	return cleaned
}

// immutableContainerExists checks if a container still exists via incus.
func immutableContainerExists(name string) bool {
	mgr := container.NewManager(name)
	exists, err := mgr.Exists()
	return err == nil && exists
}

// setImmutable sets FS_IMMUTABLE_FL on a single file or directory.
func setImmutable(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	flags, err := ioctlGetFlags(f)
	if err != nil {
		return fmt.Errorf("ioctl get flags on %s: %w", path, err)
	}

	flags |= fsImmutableFL
	if err := ioctlSetFlags(f, flags); err != nil {
		return fmt.Errorf("ioctl set flags on %s: %w", path, err)
	}

	return nil
}

// clearImmutable clears FS_IMMUTABLE_FL from a single file or directory.
func clearImmutable(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	flags, err := ioctlGetFlags(f)
	if err != nil {
		return fmt.Errorf("ioctl get flags on %s: %w", path, err)
	}

	flags &^= fsImmutableFL
	if err := ioctlSetFlags(f, flags); err != nil {
		return fmt.Errorf("ioctl set flags on %s: %w", path, err)
	}

	return nil
}

// setImmutableRecursive walks a directory tree and sets FS_IMMUTABLE_FL
// on every entry, starting from leaves and ending with the root directory.
// Setting the directory last ensures we can still traverse it while setting
// children.
func setImmutableRecursive(dirPath string) error {
	var files []string
	var dirs []string

	err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			dirs = append(dirs, path)
		} else {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("walk %s: %w", dirPath, err)
	}

	// Set immutable on files first
	for _, f := range files {
		if err := setImmutable(f); err != nil {
			return err
		}
	}

	// Set immutable on directories in reverse order (deepest first, root last)
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := setImmutable(dirs[i]); err != nil {
			return err
		}
	}

	return nil
}

// clearImmutableRecursive walks a directory tree and clears FS_IMMUTABLE_FL.
// Clears the root directory first so we can traverse into it, then children.
func clearImmutableRecursive(dirPath string) error {
	if err := clearImmutable(dirPath); err != nil {
		return err
	}

	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return fmt.Errorf("read dir %s: %w", dirPath, err)
	}

	for _, entry := range entries {
		entryPath := filepath.Join(dirPath, entry.Name())

		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}

		if entry.IsDir() {
			if err := clearImmutableRecursive(entryPath); err != nil {
				return err
			}
		} else {
			if err := clearImmutable(entryPath); err != nil {
				return err
			}
		}
	}

	return nil
}

// ioctlGetFlags reads the FS flags (FS_IOC_GETFLAGS) from the file.
func ioctlGetFlags(f *os.File) (int, error) {
	var flags int
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), fsIOCGetFlags, uintptr(unsafe.Pointer(&flags)))
	if errno != 0 {
		return 0, errno
	}
	return flags, nil
}

// ioctlSetFlags writes the FS flags (FS_IOC_SETFLAGS) to the file.
func ioctlSetFlags(f *os.File, flags int) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), fsIOCSetFlags, uintptr(unsafe.Pointer(&flags)))
	if errno != 0 {
		return errno
	}
	return nil
}

// isImmutableUnsupported returns true for errors that indicate the
// immutable attribute is not available — either missing capability (EPERM)
// or unsupported filesystem (ENOTTY/EOPNOTSUPP). Used during Apply to
// trigger graceful degradation.
func isImmutableUnsupported(err error) bool {
	if err == nil {
		return false
	}
	// Check concrete errno values via errors.Is
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return true
	}
	return isImmutableFSUnsupported(err)
}

// isImmutableFSUnsupported returns true only for errors that indicate the
// filesystem does not support the immutable attribute (ENOTTY/EOPNOTSUPP).
// Does NOT match EPERM/EACCES. Used during Remove to distinguish between
// "filesystem doesn't support this" (safe to ignore) and "missing capability"
// (hard failure — bits still set).
func isImmutableFSUnsupported(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, unix.ENOTTY) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTSUP)
}

// immutableManifestDir returns the directory for immutable lock manifests.
// It is a variable so tests can override it.
var immutableManifestDir = defaultImmutableManifestDir

// defaultImmutableManifestDir returns immutable-locks in coi's per-user
// directory (config.UserDir).
func defaultImmutableManifestDir() (string, error) {
	dir, err := config.UserDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "immutable-locks"), nil
}

// saveImmutableManifest writes the manifest to disk with user-only permissions.
func saveImmutableManifest(manifest *ImmutableManifest) error {
	dir, err := immutableManifestDir()
	if err != nil {
		return fmt.Errorf("locate manifest dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create manifest dir: %w", err)
	}

	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}

	path := filepath.Join(dir, manifest.ContainerName+".json")
	return os.WriteFile(path, data, 0o600)
}

// loadImmutableManifest reads the manifest for a container.
func loadImmutableManifest(containerName string) *ImmutableManifest {
	dir, err := immutableManifestDir()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(dir, containerName+".json"))
	if err != nil {
		return nil
	}

	var manifest ImmutableManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil
	}
	return &manifest
}

// removeImmutableManifest deletes the manifest file for a container.
func removeImmutableManifest(containerName string) {
	dir, err := immutableManifestDir()
	if err != nil {
		return
	}
	os.Remove(filepath.Join(dir, containerName+".json")) //nolint:errcheck // best-effort cleanup
}
