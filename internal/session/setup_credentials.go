package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/container"
)

// seedHostFile pushes a single host file into the container (pushHomeFile): a
// missing host file logs and skips (the user may not have signed into that
// provider yet). The caller creates the destination directory first
// (seedDirsCmd), once for all files, and fixes a destination that already
// exists (healExistingCmd).
// This is the ONE file-seeding primitive shared by the generic
// [[credentials]] entries and the builtin tools' setupCLIConfig essential-
// file loop, so the two copy paths cannot drift. A push failure degrades to a
// warning so one bad file doesn't kill the session. It reports whether the
// file was pushed into the container.
func seedHostFile(mgr container.ContainerManager, hostPath, destPath, homeDir, mode string, logger func(string)) bool {
	if _, err := os.Stat(hostPath); err != nil {
		logger(fmt.Sprintf("  - Skipping %s (not found on host)", hostPath))
		return false
	}

	logger(fmt.Sprintf("  - Copying %s -> %s", hostPath, destPath))
	if err := pushHomeFile(mgr, hostPath, destPath, homeDir, mode); err != nil {
		logger(fmt.Sprintf("  - Warning: Failed to copy %s: %v", hostPath, err))
		return false
	}
	return true
}

// pushHomeFile pushes hostPath to destPath owned by the session user
// (homeFileOwner) with mode, or the host file's mode when mode is "". Incus
// sets both only when the push creates the file; an existing destination
// keeps its owner and mode (healExistingCmd fixes them first).
func pushHomeFile(mgr container.ContainerManager, hostPath, destPath, homeDir, mode string) error {
	if mode == "" {
		info, err := os.Stat(hostPath)
		if err != nil {
			return err
		}
		mode = fmt.Sprintf("%04o", info.Mode().Perm())
	}
	owner := homeFileOwner(homeDir)
	return mgr.PushFileWithOwner(hostPath, destPath, owner, owner, mode)
}

// pushMergedHostFile writes merged to destPath, owned by the session user
// with mode 0600; with no merged content, or when that write fails, it pushes
// the host file itself (pushHomeFile). One push either way: the host file is
// never pushed first only to be overwritten.
func pushMergedHostFile(mgr container.ContainerManager, hostPath, destPath, homeDir string, merged []byte, logger func(string)) error {
	if merged != nil {
		owner := homeFileOwner(homeDir)
		err := mgr.CreateFileWithOwner(destPath, string(merged), owner, owner, "0600")
		if err == nil {
			return nil
		}
		logger(fmt.Sprintf("Warning: Failed to write merged %s, copying the host file: %v", filepath.Base(destPath), err))
	}
	return pushHomeFile(mgr, hostPath, destPath, homeDir, "")
}

// seedDirsCmd is one shell command that creates dirs and the destination dirs
// of the entries whose host file exists (homeMkdirCmd), each once.
func seedDirsCmd(dirs []string, entries []CredentialEntry, homeDir string) string {
	for _, e := range entries {
		if _, err := os.Stat(e.HostPath); err == nil {
			dirs = append(dirs, filepath.Dir(e.ContainerPath))
		}
	}
	seen := map[string]bool{}
	var cmds []string
	for _, d := range dirs {
		if !seen[d] {
			seen[d] = true
			cmds = append(cmds, homeMkdirCmd(d, homeDir))
		}
	}
	return joinCmds(cmds)
}

// joinCmds chains the non-empty cmds with &&.
func joinCmds(cmds []string) string {
	var out []string
	for _, c := range cmds {
		if c != "" {
			out = append(out, c)
		}
	}
	return strings.Join(out, " && ")
}

// healExistingCmd is a shell command that gives path, when it exists, the
// session user as owner (chown -R, unless the home is /root) and mode (when
// set): what a push gives a file it creates, but not one that is already
// there. It succeeds when path does not exist; "" when there is no path or
// nothing to set.
func healExistingCmd(path, homeDir, mode string) string {
	if path == "" {
		return ""
	}
	p := shellEscape(path)
	var fix []string
	if homeDir != "/root" {
		fix = append(fix, fmt.Sprintf("chown -R %d:%d %s", container.CodeUID, container.CodeUID, p))
	}
	if mode != "" {
		fix = append(fix, fmt.Sprintf("chmod %s %s", shellEscape(mode), p))
	}
	if len(fix) == 0 {
		return ""
	}
	return fmt.Sprintf("if [ -e %s ]; then %s || exit 1; fi", p, strings.Join(fix, " && "))
}

// SetupCredentials copies each configured credential entry (catalog bundle or
// ad-hoc) from host to container via seedHostFile. Tolerant of a missing host
// file (e.g. the user hasn't signed into the referenced provider yet), logs
// and skips rather than failing the whole session. Safe to call again on
// session resume: each entry is independently idempotent (re-push, re-chown,
// re-chmod).
// SetupCredentials applies a (possibly nil) CredentialConfig to a running
// container, seeding each [[credentials]] entry from host to container. Exported
// so the run pipeline can apply credentials the same way session.Setup does for
// the shell path (#726 follow-up). A nil/empty config is a no-op. It returns
// the entries copied, which the caller hands to ConfigureTimezoneAndMiseTrust
// to record in the copy manifest without an exec of its own.
func SetupCredentials(mgr container.ContainerManager, homeDir string, cc *CredentialConfig, logger func(string)) ([]CredentialEntry, error) {
	if cc == nil || len(cc.Entries) == 0 {
		return nil, nil
	}
	return setupCredentials(mgr, homeDir, cc.Entries, logger)
}

// setupCredentials seeds each entry and returns the ones actually copied in
// (ContainerPath resolved to the absolute destination), so the grants report
// lists exactly what landed. One exec first creates every destination dir and
// fixes the owner and mode of destinations that already exist (a refresh on
// --resume or a reused container), so the pushes need no exec of their own.
func setupCredentials(mgr container.ContainerManager, homeDir string, entries []CredentialEntry, logger func(string)) ([]CredentialEntry, error) {
	resolved := make([]CredentialEntry, len(entries))
	for i, entry := range entries {
		entry.ContainerPath = credentialDestPath(entry, homeDir)
		resolved[i] = entry
	}
	cmds := []string{seedDirsCmd(nil, resolved, homeDir)}
	for _, entry := range resolved {
		if _, err := os.Stat(entry.HostPath); err == nil {
			cmds = append(cmds, healExistingCmd(entry.ContainerPath, homeDir, entry.Mode))
		}
	}
	if cmd := joinCmds(cmds); cmd != "" {
		if _, err := mgr.ExecCommand(cmd, container.ExecCommandOptions{Capture: true}); err != nil {
			return nil, fmt.Errorf("failed to create credential directories: %w", err)
		}
	}
	var copied []CredentialEntry
	for _, entry := range resolved {
		if seedHostFile(mgr, entry.HostPath, entry.ContainerPath, homeDir, entry.Mode, logger) {
			copied = append(copied, entry)
		}
	}
	return copied, nil
}

// credentialDestPath resolves an entry's destination: absolute as-is, else
// relative to the container home.
func credentialDestPath(entry CredentialEntry, homeDir string) string {
	if filepath.IsAbs(entry.ContainerPath) {
		return entry.ContainerPath
	}
	return filepath.Join(homeDir, entry.ContainerPath)
}
