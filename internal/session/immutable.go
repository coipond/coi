package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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
// For directories, applies recursively. Without CAP_LINUX_IMMUTABLE it warns
// and returns nil before any per-path work. It saves the crash-recovery
// manifest once, before setting any bit, listing every path the call will
// set: a failed save sets nothing, and a crash mid-loop still leaves every
// possibly-set path for RemoveImmutable to clear. Returns the list of paths
// that were made immutable (empty if degraded). On non-Linux platforms,
// returns nil silently.
func ApplyImmutable(workspacePath string, protectedPaths []string, containerName string, logger func(string)) []string {
	if runtime.GOOS != "linux" {
		return nil
	}

	// Without CAP_LINUX_IMMUTABLE no set can succeed, so bail before the
	// per-path checks and the manifest write: a host without the capability
	// pays one /proc read per start and leaves nothing to clean up.
	if !processHasImmutableCapability() {
		logImmutableUnavailable(logger, "CAP_LINUX_IMMUTABLE not held")
		return nil
	}

	// Collect the paths to set first, so the manifest can list all of them in
	// one write before any bit is set. The checks are the same ones the set loop
	// would do; running them up front keeps the manifest a single write instead
	// of one per path.
	dirs := realDirs{}
	type target struct {
		relPath  string
		hostPath string
		isDir    bool
	}
	var targets []target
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

		targets = append(targets, target{relPath, hostPath, info.IsDir()})
	}
	if len(targets) == 0 {
		return nil
	}

	// Save the manifest before setting any bit. If the manifest dir is
	// unusable, nothing is set, so a failed save never strands an immutable
	// path.
	paths := make([]string, len(targets))
	for i, t := range targets {
		paths[i] = t.relPath
	}
	if err := saveManifestForApplied(paths, workspacePath, containerName); err != nil {
		logger(fmt.Sprintf("Warning: Cannot save immutable lock manifest, so protected paths get no immutable attribute: %v", err))
		logger("  Protected paths rely on read-only bind mounts only (bypassable with root in container).")
		return nil
	}

	// kept lists the paths the manifest must keep: the ones whose bit was set,
	// plus the ones whose set failed in a way that could have left a partial
	// bit (a directory can be partly set). applied lists only the paths that
	// were actually set, and is the return value.
	var kept, applied []string
	for _, t := range targets {
		var err error
		if t.isDir {
			err = setImmutableRecursive(t.hostPath)
		} else {
			err = setImmutable(t.hostPath)
		}

		if err != nil {
			// Graceful degradation: missing capability or unsupported filesystem
			if isImmutableUnsupported(err) {
				logImmutableUnavailable(logger, err.Error())
				// This path and the rest get no bit, so rewrite the manifest to
				// the kept paths. Earlier kept paths may still hold their bits.
				if len(kept) > 0 {
					if err := saveManifestForApplied(kept, workspacePath, containerName); err != nil {
						logger(fmt.Sprintf("Warning: Failed to update immutable lock manifest: %v", err))
					}
				} else {
					removeImmutableManifest(containerName)
				}
				return nil
			}
			logger(fmt.Sprintf("Warning: Failed to set immutable on %s: %v", t.relPath, err))
			// A directory can be partly set, so keep it listed for cleanup,
			// but do not report it as applied.
			kept = append(kept, t.relPath)
			continue
		}

		kept = append(kept, t.relPath)
		applied = append(applied, t.relPath)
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

// processHasImmutableCapability reports whether the process holds
// CAP_LINUX_IMMUTABLE, which FS_IOC_SETFLAGS needs for every set. It is a
// variable so tests can force either side of the check.
var processHasImmutableCapability = defaultProcessHasImmutableCapability

// defaultProcessHasImmutableCapability reads the same CapEff bit as the
// health check (health imports session, so the parse cannot be shared).
// An unreadable or unparseable status reports capable: the set loop then
// meets the real error and degrades there.
func defaultProcessHasImmutableCapability() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return true
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		var capEff uint64
		if _, err := fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), "%x", &capEff); err != nil {
			return true
		}
		const capLinuxImmutable = uint64(1) << 9 // CAP_LINUX_IMMUTABLE is bit 9
		return capEff&capLinuxImmutable != 0
	}
	return true
}

// logImmutableUnavailable logs the degradation warning and the setcap fix.
// reason names why no bit could be set: the missing capability, or the ioctl
// error that stopped the set loop.
func logImmutableUnavailable(logger func(string), reason string) {
	logger(fmt.Sprintf("Warning: Cannot set immutable attribute on protected paths: %s", reason))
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

	var failures int
	for _, relPath := range manifest.Paths {
		if err := validateRelPath(relPath); err != nil {
			continue
		}

		hostPath := filepath.Join(manifest.Workspace, filepath.Clean(relPath))

		info, err := os.Lstat(hostPath)
		if err != nil {
			continue // path gone, nothing to clear
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		// A FIFO, socket or device node never got the bit: the set refuses it
		// (so the manifest saved before the set can name one). Nothing to clear,
		// and it must not hold the manifest back; it is not opened here.
		if !info.IsDir() && !info.Mode().IsRegular() {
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

	if failures == 0 {
		removeImmutableManifest(containerName)
	}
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

// openForFlags opens path for the flag ioctls without ever blocking or
// following a symlink: O_NONBLOCK keeps a FIFO from stalling the open, and
// O_NOFOLLOW refuses a symlink swapped in after an earlier Lstat. The opened
// object is checked with fstat, so only a regular file or a directory goes on
// to the ioctl.
func openForFlags(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is a %s, not a regular file or a directory", path, fileTypeName(info.Mode()))
	}
	return f, nil
}

// fileTypeName names the type of a file mode for an error message.
func fileTypeName(m os.FileMode) string {
	switch {
	case m&os.ModeNamedPipe != 0:
		return "named pipe (FIFO)"
	case m&os.ModeSocket != 0:
		return "socket"
	case m&os.ModeCharDevice != 0:
		return "character device"
	case m&os.ModeDevice != 0:
		return "block device"
	case m&os.ModeSymlink != 0:
		return "symlink"
	}
	return "special file (" + m.Type().String() + ")"
}

// setImmutable sets FS_IMMUTABLE_FL on a single regular file or directory.
func setImmutable(path string) error {
	f, err := openForFlags(path)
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

// clearImmutable clears FS_IMMUTABLE_FL from a single regular file or directory.
func clearImmutable(path string) error {
	f, err := openForFlags(path)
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
		switch {
		case info.IsDir():
			dirs = append(dirs, path)
		case info.Mode().IsRegular():
			files = append(files, path)
		default:
			// A FIFO, socket or device node (a guest can plant one) cannot
			// be protected and must not be opened: fail, never skip.
			return fmt.Errorf("%s is a %s, not a regular file or a directory", path, fileTypeName(info.Mode()))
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
		} else if !info.Mode().IsRegular() {
			// setImmutableRecursive refuses these, so none ever got the bit.
			continue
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
