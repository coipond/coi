package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// tmpBaseDir holds the per-user runtime directory without $XDG_RUNTIME_DIR.
var tmpBaseDir = "/tmp"

// currentUID is the uid the runtime directory must belong to.
var currentUID = os.Getuid

// fileOwnerUID returns the uid of the file info describes, and reports
// whether the owner is known at all.
var fileOwnerUID = func(info os.FileInfo) (int, bool) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), true
	}
	return 0, false
}

// UserDir returns coi's per-user directory: ~/.coi, or the per-user runtime
// directory when the home directory is unknown, so that coi never uses a
// directory another user can write.
func UserDir() (string, error) {
	if homeDir, err := os.UserHomeDir(); err == nil {
		return filepath.Join(homeDir, ".coi"), nil
	}
	return userRuntimeDir()
}

// userRuntimeDir returns coi's per-user runtime directory, $XDG_RUNTIME_DIR/coi
// or else /tmp/coi-<uid>, created with mode 0700. It refuses an existing one
// that is not a directory, belongs to another user or is group or world
// writable.
func userRuntimeDir() (string, error) {
	dir := filepath.Join(tmpBaseDir, "coi-"+strconv.Itoa(currentUID()))
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(xdg) {
		dir = filepath.Join(xdg, "coi")
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) { //nolint:gosec // G703: $XDG_RUNTIME_DIR or /tmp + fixed suffix, checked below
		return "", fmt.Errorf("failed to create runtime directory: %w", err)
	}
	info, err := os.Lstat(dir) //nolint:gosec // G703: same path as above
	if err != nil {
		return "", fmt.Errorf("failed to check runtime directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("runtime directory %s is not a directory; remove it or set $HOME", dir)
	}
	if uid, ok := fileOwnerUID(info); ok && uid != currentUID() {
		return "", fmt.Errorf("runtime directory %s belongs to uid %d, not to the current user (uid %d); remove it or set $HOME",
			dir, uid, currentUID())
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return "", fmt.Errorf("runtime directory %s is group or world writable (mode %04o); run chmod 700 on it or set $HOME",
			dir, perm)
	}
	return dir, nil
}
