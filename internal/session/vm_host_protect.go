package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/coipond/coi/internal/config"
)

// VMHostProtection is how a VM session protects the workspace's protected
// paths: by the host-side immutable bit ALONE. A VM gets no protect devices at
// all: single-file disk devices fail on a VM, and read-only directory shares
// are a follow-up (phase 2). The bit covers files and directories (an immutable
// directory blocks creating, unlinking and renaming entries in it), and it holds
// through virtiofs against the guest's root.
//
// Unlike the container path, a failed or partial ApplyImmutable is an ERROR
// here: nothing else protects the paths, so the session must not start.
// It returns the effective protected paths (those that exist), the ones the bit
// was set on, and the error naming the first path it could not protect. The
// manifest of the paths already set is saved first, so `coi clean` can clear
// them.
func VMHostProtection(workspacePath string, protectedPaths []string, sec *config.SecurityConfig, scan NestedGitScan, writableHooks, hostImmutable bool, containerName string, logger func(string)) (effective, applied []string, err error) {
	dirs := realDirs{}
	paths := expandGitWorktreeProtectedPaths(workspacePath, protectedPaths, sec, dirs)
	paths = expandNestedGit(workspacePath, paths, sec, scan, writableHooks, dirs)
	seen := map[string]bool{}
	for _, rel := range paths {
		cleaned := filepath.Clean(rel)
		if seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		if err := materializeProtected(workspacePath, rel, cleaned, hostImmutable); err != nil {
			return effective, nil, err
		}
		if _, statErr := os.Lstat(filepath.Join(workspacePath, cleaned)); statErr == nil {
			effective = append(effective, rel)
		}
	}
	if len(effective) == 0 {
		return nil, nil, nil
	}
	if !hostImmutable {
		return effective, nil, fmt.Errorf("[security] protected_paths need host_immutable = true with [container] backend = \"vm\": the host immutable bit is the only protection a VM has")
	}
	applied, err = applyImmutableStrict(workspacePath, effective, containerName)
	if err != nil {
		return effective, applied, err
	}
	logger(fmt.Sprintf("Protected paths are enforced by the host immutable bit (a VM mounts no protect devices): %d", len(applied)))
	return effective, applied, nil
}

// materializeProtected creates the placeholder (empty file or directory) of an
// absent built-in protected path, as the container path does before mounting
// (ensureProtectedExists), so the bit lands on it and the guest cannot plant
// the path for the host to read or run later. A user-added absent path stays
// absent (nothing to protect), an invalid one is left to applyImmutableStrict.
// Without host_immutable nothing is created: the caller refuses the session.
func materializeProtected(workspacePath, rel, cleaned string, hostImmutable bool) error {
	if !hostImmutable || validateRelPath(rel) != nil {
		return nil
	}
	err := ensureProtectedExists(workspacePath, filepath.Join(workspacePath, cleaned), cleaned)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot materialize the absent protected path %q before setting the host immutable bit: %w", rel, err)
	}
	return nil
}

// applyImmutableStrict sets the immutable bit on every path (a directory
// recursively) and fails on the first one it cannot: an invalid path, a symlink
// in its parents, a symlink as the path itself (never followed, never
// skipped: the bit on a link protects nothing), or a refused ioctl.
//
// Every path is checked first, with no side effect. Then the manifest naming
// all of them is saved BEFORE the first bit is set, as the container path does
// (#1331): a failed save sets nothing, and a set that fails halfway (a tree is
// partly marked) leaves the manifest naming everything that may carry a bit, so
// `coi clean` clears it. On a failed set, the returned paths are those whose
// set was attempted, the failing one included.
func applyImmutableStrict(workspacePath string, paths []string, containerName string) ([]string, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("the host immutable bit is Linux-only: a VM's protected paths cannot be enforced on %s", runtime.GOOS)
	}
	dirs := realDirs{}
	for _, rel := range paths {
		refuse := func(err error) error {
			return fmt.Errorf("cannot set the host immutable bit on protected path %q: %w", rel, err)
		}
		if err := validateRelPath(rel); err != nil {
			return nil, refuse(err)
		}
		if dirs.symlinkedParent(workspacePath, rel) != "" {
			return nil, refuse(fmt.Errorf("a parent of it is a symlink"))
		}
		info, err := os.Lstat(filepath.Join(workspacePath, filepath.Clean(rel)))
		if err != nil {
			return nil, refuse(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, refuse(fmt.Errorf("it is a symlink"))
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}
	if err := saveManifestForApplied(paths, workspacePath, containerName); err != nil {
		return nil, fmt.Errorf("cannot save the immutable lock manifest, so no host immutable bit is set: %w", err)
	}
	var attempted []string
	for _, rel := range paths {
		attempted = append(attempted, rel)
		hostPath := filepath.Join(workspacePath, filepath.Clean(rel))
		info, err := os.Lstat(hostPath)
		if err == nil {
			if info.IsDir() {
				err = setImmutableTree(hostPath)
			} else {
				err = setImmutableFile(hostPath)
			}
		}
		if err != nil {
			return attempted, fmt.Errorf("cannot set the host immutable bit on protected path %q (the manifest names it, so `coi clean` clears what was set): %w", rel, err)
		}
	}
	return attempted, nil
}

// setImmutableFile and setImmutableTree set the bit on one file / a directory
// tree; variables so tests can observe and fail them without CAP_LINUX_IMMUTABLE.
var (
	setImmutableFile = setImmutable
	setImmutableTree = setImmutableRecursive
)
