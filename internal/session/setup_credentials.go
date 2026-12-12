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
// (seedDirOps), once for all files, and fixes a destination that already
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
// the host file itself (pushHomeFile).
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

// seedDirOps creates dirs and the destination dirs of the entries whose host
// file exists (homeMkdirCmd), each once.
func seedDirOps(dirs []string, entries []CredentialEntry, homeDir string) []guestOp {
	for _, e := range entries {
		if _, err := os.Stat(e.HostPath); err == nil {
			dirs = append(dirs, filepath.Dir(e.ContainerPath))
		}
	}
	seen := map[string]bool{}
	var ops []guestOp
	for _, d := range dirs {
		if !seen[d] {
			seen[d] = true
			ops = append(ops, guestCmd(homeMkdirCmd(d, homeDir)))
		}
	}
	return ops
}

// appendCmdOps appends a guestCmd for each non-empty cmd.
func appendCmdOps(ops []guestOp, cmds ...string) []guestOp {
	for _, c := range cmds {
		if c != "" {
			ops = append(ops, guestCmd(c))
		}
	}
	return ops
}

// healExistingCmd is a shell command that gives path, when it exists, the
// session user as owner (recursively, unless the home is /root) and mode (when
// set): what a push gives a file it creates, but not one that is already
// there. It leaves mount points alone (healMountScan): a read-only mount
// cannot be changed, and a writable one is the host's to own. It succeeds
// when path does not exist and fails when the fix fails; "" when there is no
// path or nothing to set.
func healExistingCmd(path, homeDir, mode string) string {
	return healCmd(path, homeDir, mode, false)
}

// healFailedMarker starts each line healOrWarnCmd prints for a path it could
// not fix, followed by the path.
const healFailedMarker = "coi:heal-failed "

// healOrWarnCmd is healExistingCmd that does not fail the script: a path it
// cannot fix (EPERM on a read-only mount, an immutable file) prints a
// healFailedMarker line instead (healFailures), so one bad file does not stop
// the others.
func healOrWarnCmd(path, homeDir, mode string) string {
	return healCmd(path, homeDir, mode, true)
}

// healMountScan is a bash snippet that reads the container's mount table
// (/proc/self/mountinfo, with its octal escapes decoded) for the path in
// $COI_P. It sets __coi_root=1 when that path is itself a mount point, and
// fills __coi_prune with a find expression that skips each mount point below
// it (#1232): user [[mounts]] attach before setup runs, and chown on a
// read-only mount fails with EROFS even when the owner already matches.
const healMountScan = `__coi_root=0; __coi_prune=(); ` +
	`while IFS= read -r __coi_m; do ` +
	`if [ "$__coi_m" = "=" ]; then __coi_root=1; ` +
	`else __coi_prune+=(-path "$(printf '%s' "$__coi_m" | sed 's/[][*?\\]/\\&/g')" -prune -o); fi; ` +
	`done < <(awk 'BEGIN { p = ENVIRON["COI_P"]; n = length(p) } ` +
	`{ m = $5; gsub(/\\040/, " ", m); gsub(/\\011/, "\t", m); gsub(/\\012/, "\n", m); gsub(/\\134/, "\\", m); ` +
	`if (m == p) print "="; else if (substr(m, 1, n + 1) == p "/") print m }' /proc/self/mountinfo)`

// healCmd is the command of healExistingCmd and, with warn, healOrWarnCmd.
func healCmd(path, homeDir, mode string, warn bool) string {
	if path == "" {
		return ""
	}
	p := container.ShellQuote(path)
	var fix []string
	if homeDir != "/root" {
		// chown -h: a symlink in the tree is changed itself, never followed.
		fix = append(fix, fmt.Sprintf(`find %s "${__coi_prune[@]}" -exec chown -h %d:%d {} +`, p, container.CodeUID, container.CodeUID))
	}
	if mode != "" {
		fix = append(fix, fmt.Sprintf("chmod %s %s", container.ShellQuote(mode), p))
	}
	if len(fix) == 0 {
		return ""
	}
	run := strings.Join(fix, " && ")
	if warn {
		run = fmt.Sprintf("{ %s; } 2>/dev/null || echo %s", run, container.ShellQuote(healFailedMarker+path))
	}
	return fmt.Sprintf("if [ -e %[1]s ]; then export COI_P=%[1]s; %[2]s; if [ $__coi_root = 0 ]; then %[3]s; fi; fi", p, healMountScan, run)
}

// healFailures returns the paths healOrWarnCmd reported in out.
func healFailures(out string) []string {
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		if p, ok := strings.CutPrefix(line, healFailedMarker); ok {
			paths = append(paths, p)
		}
	}
	return paths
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
// --resume or a reused container).
// Only a failed mkdir fails it: a destination it cannot fix is a warning, and
// every file is still pushed.
func setupCredentials(mgr container.ContainerManager, homeDir string, entries []CredentialEntry, logger func(string)) ([]CredentialEntry, error) {
	resolved := make([]CredentialEntry, len(entries))
	for i, entry := range entries {
		entry.ContainerPath = credentialDestPath(entry, homeDir)
		resolved[i] = entry
	}
	ops := seedDirOps(nil, resolved, homeDir)
	for _, entry := range resolved {
		if _, err := os.Stat(entry.HostPath); err == nil {
			ops = appendCmdOps(ops, healOrWarnCmd(entry.ContainerPath, homeDir, entry.Mode))
		}
	}
	if len(ops) > 0 {
		out, err := runGuestOpsOutput(mgr, ops, container.ExecCommandOptions{})
		if err != nil {
			return nil, fmt.Errorf("failed to create credential directories: %w", err)
		}
		for _, p := range healFailures(out) {
			logger(fmt.Sprintf("  - Warning: Failed to set owner or mode of existing %s", p))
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
