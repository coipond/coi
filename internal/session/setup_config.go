package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// readContainerFile reads a file from inside the container via cat
func readContainerFile(mgr container.ContainerExecution, path string) ([]byte, error) {
	content, err := mgr.ExecCommand(fmt.Sprintf("cat %s", path), container.ExecCommandOptions{Capture: true})
	if err != nil {
		return nil, fmt.Errorf("failed to read %s from container: %w", path, err)
	}
	return []byte(content), nil
}

// restoreSessionData restores tool config directory from a saved session
// Used when resuming a non-persistent session (container was deleted and recreated)
// pushed reports whether the saved directory landed in the container, even if
// a later step (the chown) failed: its files are in the container either way.
func restoreSessionData(mgr container.ContainerManager, resumeID, homeDir, sessionsDir string, t tool.Tool, logger func(string)) (pushed bool, err error) {
	configDirName := t.ConfigDirName()
	sourceConfigDir := filepath.Join(sessionsDir, resumeID, configDirName)

	// Check if directory exists
	if info, err := os.Stat(sourceConfigDir); err != nil || !info.IsDir() {
		return false, fmt.Errorf("no saved session data found for %s", resumeID)
	}

	logger(fmt.Sprintf("Restoring session data from %s", resumeID))

	destConfigPath := filepath.Join(homeDir, configDirName)
	mounts, err := guestMountPoints(mgr, destConfigPath)
	if err != nil {
		logger(fmt.Sprintf("Warning: Could not read the container's mounts: %v", err))
	}
	if err := pushSkippingMounts(mgr, sourceConfigDir, destConfigPath, homeDir, mounts); err != nil {
		return false, fmt.Errorf("failed to push %s directory: %w", configDirName, err)
	}

	// The push sets the owner only of entries in the saved tree; others
	// already in the config dir are fixed here.
	if cmd := healExistingCmd(destConfigPath, homeDir, ""); cmd != "" {
		if _, err := mgr.ExecCommand(cmd, container.ExecCommandOptions{}); err != nil {
			return true, fmt.Errorf("failed to set ownership: %w", err)
		}
	}

	logger("Session data restored successfully")
	return true, nil
}

// toolHostFiles maps the tool's host config files to where setup copies them in
// the container: each essential config file into the tool's config dir, and the
// state file (if the tool has one) into the home dir beside it. setupCLIConfig,
// injectCredentials and the grants report all derive the paths from here, so a
// copied file and its report row cannot disagree. state is zero when the tool
// has no state file.
func toolHostFiles(hostCLIConfigPath, homeDir string, tcf tool.ToolWithConfigDirFiles) (essential []CredentialEntry, state CredentialEntry) {
	stateDir := filepath.Join(homeDir, tcf.ConfigDirName())
	for _, f := range tcf.EssentialConfigFiles() {
		essential = append(essential, CredentialEntry{HostPath: filepath.Join(hostCLIConfigPath, f), ContainerPath: filepath.Join(stateDir, f)})
	}
	if name := tcf.StateConfigFileName(); name != "" {
		state = CredentialEntry{HostPath: filepath.Join(filepath.Dir(hostCLIConfigPath), name), ContainerPath: filepath.Join(homeDir, name)}
	}
	return essential, state
}

// injectCredentials copies essential config files and sandbox settings from host to container when resuming.
// This ensures fresh authentication while preserving the session conversation history.
// Uses the ToolWithConfigDirFiles interface so each tool declares its own files and layout.
// It returns the host files it copied in, for the grants report.
func injectCredentials(mgr container.ContainerManager, hostCLIConfigPath, homeDir string, tcf tool.ToolWithConfigDirFiles, logger func(string)) (copied []CredentialEntry, err error) {
	logger("Injecting fresh credentials and config for session resume...")

	configDirName := tcf.ConfigDirName()
	stateDir := filepath.Join(homeDir, configDirName)
	essentialFiles, stateFile := toolHostFiles(hostCLIConfigPath, homeDir, tcf)

	// A saved session's WAL would be replayed over the fresh DB.
	stale := map[string][]string{}
	if sw, ok := tcf.(tool.ToolWithSQLiteWALFiles); ok && hostCLIConfigPath != "" {
		for _, db := range sw.SQLiteWALFiles() {
			if _, err := os.Stat(filepath.Join(hostCLIConfigPath, db)); err == nil {
				containerDB := filepath.Join(stateDir, db)
				dir := filepath.Dir(containerDB)
				stale[dir] = append(stale[dir], containerDB+"-wal", containerDB+"-shm")
			}
		}
	}
	madeDirs := map[string]bool{stateDir: len(stale[stateDir]) == 0}
	sandboxSettings := tcf.GetSandboxSettings()
	settingsPath := filepath.Join(stateDir, tcf.SandboxSettingsFileName())
	var settingsFile *CredentialEntry
	// Copy essential config files from host — only those that exist on host
	for _, f := range essentialFiles {
		if hostCLIConfigPath == "" {
			break
		}
		if _, err := os.Stat(f.HostPath); err == nil {
			logger(fmt.Sprintf("  - Refreshing %s", filepath.Base(f.ContainerPath)))
			// A file in a subdir (goose's chatgpt_codex/tokens.json) may be new
			// to the saved session, and PushFile does not create its parent.
			if dir := filepath.Dir(f.ContainerPath); !madeDirs[dir] {
				args := []string{"mkdir", "-p", dir}
				if rm := stale[dir]; len(rm) > 0 {
					args = append([]string{"sh", "-c", `mkdir -p "$1" && shift && rm -f "$@"`, "sh", dir}, rm...)
				}
				if err := mgr.ExecArgs(args, container.ExecCommandOptions{}); err != nil {
					logger(fmt.Sprintf("  - Warning: Failed to prepare %s: %v", dir, err))
					continue
				}
				madeDirs[dir] = true
			}
			if len(sandboxSettings) > 0 && f.ContainerPath == settingsPath {
				// Pushed once below, merged with the sandbox settings.
				settingsFile = &f
				continue
			}
			if err := pushHomeFile(mgr, f.HostPath, f.ContainerPath, homeDir, ""); err != nil {
				logger(fmt.Sprintf("  - Warning: Failed to copy %s: %v", filepath.Base(f.ContainerPath), err))
			} else {
				copied = append(copied, f)
			}
		}
	}

	// Inject sandbox settings into the tool's sandbox target file
	if len(sandboxSettings) > 0 {
		sandboxTarget := tcf.SandboxSettingsFileName()
		logger(fmt.Sprintf("Refreshing sandbox settings in %s...", sandboxTarget))

		// The host file when there is one, else the container's (may have been
		// modified in-container)
		var existingContent []byte
		if settingsFile != nil {
			if content, err := os.ReadFile(settingsFile.HostPath); err == nil {
				existingContent = content
			}
		} else if content, err := readContainerFile(mgr, settingsPath); err == nil {
			existingContent = content
		}

		merged, parseErr, err := mergeJSONSettings(existingContent, sandboxSettings)
		if parseErr != nil {
			logger(fmt.Sprintf("Warning: Existing %s has invalid JSON, overwriting with sandbox settings: %v", sandboxTarget, parseErr))
		}
		if err != nil {
			logger(fmt.Sprintf("Warning: Failed to merge sandbox settings: %v", err))
			merged = nil
		}
		switch {
		case settingsFile != nil:
			if err := pushMergedHostFile(mgr, settingsFile.HostPath, settingsPath, homeDir, merged, logger); err != nil {
				logger(fmt.Sprintf("Warning: Failed to write %s: %v", sandboxTarget, err))
			} else {
				copied = append(copied, *settingsFile)
			}
		case merged != nil:
			owner := homeFileOwner(homeDir)
			if err := mgr.CreateFileWithOwner(settingsPath, string(merged), owner, owner, "0600"); err != nil {
				logger(fmt.Sprintf("Warning: Failed to write %s: %v", sandboxTarget, err))
			}
		}
	}

	// Copy and refresh tool state config file (e.g., .claude.json) — only if tool uses one
	stateConfigFilename := tcf.StateConfigFileName()
	if stateConfigFilename != "" && hostCLIConfigPath != "" {
		stateConfigPath := stateFile.HostPath

		if _, err := os.Stat(stateConfigPath); err == nil {
			logger(fmt.Sprintf("Copying %s for session resume...", stateConfigFilename))
			var merged []byte
			if len(sandboxSettings) > 0 {
				logger(fmt.Sprintf("Injecting sandbox settings into %s...", stateConfigFilename))
				merged = mergedStateConfig(tcf, stateConfigPath, sandboxSettings, logger)
			}
			if err := pushMergedHostFile(mgr, stateConfigPath, stateFile.ContainerPath, homeDir, merged, logger); err != nil {
				logger(fmt.Sprintf("Warning: Failed to copy %s: %v", stateConfigFilename, err))
			} else {
				copied = append(copied, stateFile)
			}
		}
	}

	// Fix ownership of the saved session's files, the dirs made above and an
	// existing state file: a push sets the owner only of a file it creates.
	if homeDir != "/root" {
		chown := appendCmdOps(nil,
			healOrWarnCmd(stateDir, homeDir, ""),
			healOrWarnCmd(stateFile.ContainerPath, homeDir, ""))
		out, err := runGuestOpsOutput(mgr, chown, container.ExecCommandOptions{})
		if err != nil {
			logger(fmt.Sprintf("Warning: Failed to set %s directory ownership: %v", configDirName, err))
		}
		for _, p := range healFailures(out) {
			logger(fmt.Sprintf("Warning: Failed to set the owner of existing %s", p))
		}
	}

	logger("Credentials and config injected successfully")
	return copied, nil
}

// containerCommandRunner is the narrow slice of the container manager that
// toolConfigSeeded needs, so the probe can be unit-tested with a tiny fake.
type containerCommandRunner interface {
	ExecCommand(command string, opts container.ExecCommandOptions) (string, error)
}

// toolConfigSeeded reports whether this tool's config has already been seeded in
// the container, by probing for any of the tool's ESSENTIAL config files. On
// persistent reuse this decides whether a re-entering tool needs seeding: a
// profile that shares [container] session_name but sets a different [tool] name
// lands in the existing container, where the new tool hasn't been seeded yet
// (#708 follow-up).
//
// It keys off the tool's own config files, not the dir's existence or content:
// the base image pre-creates the config dirs (empty for claude/codex) and a
// third-party agent installer can leave unrelated files in another tool's dir
// (pi/omp), so neither `test -d` nor "dir non-empty" is a reliable signal — but
// an essential config file only appears once the tool has actually been
// configured. The check is a single `test -f a || test -f b || …`, succeeding
// (err == nil) if any essential file exists. Paths are home + config dir +
// file names: a built-in's come from the embedded catalog and a declared
// tool's are limited to shell-safe characters by Validate, so no
// shell-quoting is needed.
func toolConfigSeeded(mgr containerCommandRunner, homeDir string, tcf tool.ToolWithConfigDirFiles) bool {
	dir := filepath.Join(homeDir, tcf.ConfigDirName())
	files := tcf.EssentialConfigFiles()
	if len(files) == 0 {
		return false // nothing identifies a seeded config; treat as unseeded
	}
	tests := make([]string, 0, len(files))
	for _, f := range files {
		tests = append(tests, "test -f "+filepath.Join(dir, f))
	}
	_, err := mgr.ExecCommand(strings.Join(tests, " || "), container.ExecCommandOptions{Capture: true})
	return err == nil
}

// clearToolMemoryCmd composes the clear exec. The ownership mark goes down
// before the removal and the new owner is recorded only after it, each step
// joined with && so a failed step fails the exec: a removal that did not
// happen must not leave the mark naming the new session, and a mark that
// could not be taken down must stop the removal instead of erasing memory
// under a stale claim.
func clearToolMemoryCmd(args []string, mark, markID string) string {
	cmd := "rm -rf -- " + strings.Join(args, " ")
	if mark != "" {
		cmd = ": > " + mark + " && " + cmd
		if markID != "" {
			cmd += " && printf %s " + markID + " > " + mark
		}
	}
	return cmd
}

// clearToolMemory removes the tool's memory files (tool.ToolWithMemoryPaths)
// from the container, so a new session starts without the history of earlier
// ones while the rest of the container stays. It runs as the session user (the
// code user, root only for a /root home): the paths sit in a dir the agent
// controls, and root would follow a planted symlink out of it. Paths are
// home + config dir + memory paths, which a declared tool's Validate limits
// to shell-safe characters, so no shell-quoting is needed. Saved sessions on
// the host are not touched. It reports whether it ran the removal (false for
// a tool without memory paths), not whether any path existed: rm -rf of a
// missing path succeeds.
//
// markName names the tool's ownership mark in the home. The removal takes
// the mark down with the memory it erases, in the same exec: if coi dies
// between the two, the container must not still claim the erased memory
// for its old owner. With markID the exec then records the new owner (a
// new session whose clear this is); with markID empty the mark stays empty,
// naming nobody - a resume that restores over the clear writes the new
// owner itself, after its push.
func clearToolMemory(mgr containerCommandRunner, homeDir string, t tool.Tool, markName, markID string, logger func(string)) (bool, error) {
	tmp, ok := t.(tool.ToolWithMemoryPaths)
	if !ok || t.ConfigDirName() == "" {
		return false, nil
	}
	dir := filepath.Join(homeDir, t.ConfigDirName())
	args := make([]string, 0, len(tmp.MemoryPaths()))
	for _, p := range tmp.MemoryPaths() {
		args = append(args, filepath.Join(dir, p))
	}
	if len(args) == 0 {
		return false, nil
	}
	if markID != "" && ValidateSessionID(markID) != nil {
		return false, fmt.Errorf("invalid session id %q", markID)
	}
	logger(fmt.Sprintf("Starting %s without memory of earlier sessions ([tool] memory = \"fresh\")", t.Name()))
	uid := homeFileOwner(homeDir)
	mark := ""
	if markName != "" {
		mark = filepath.Join(homeDir, markName)
	}
	if _, err := mgr.ExecCommand(clearToolMemoryCmd(args, mark, markID), container.ExecCommandOptions{User: &uid, Capture: true}); err != nil {
		return false, fmt.Errorf("failed to clear %s memory: %w", t.Name(), err)
	}
	return true, nil
}

// toolSessionLive reports whether the tool may still run in the container:
// coi's tmux session for it exists, or a process with the tool's name runs
// (a direct-mode session). A failed probe counts as live, so memory is never
// removed under a running tool by mistake. It runs as the tool's user: tmux
// keeps one socket per uid, so root would not see the code user's session.
// The names are coi-controlled (container name, sanitized [tool] binary), so
// no shell-quoting is needed.
func toolSessionLive(mgr containerCommandRunner, containerName, homeDir string, t tool.Tool) bool {
	comm := filepath.Base(t.Binary())
	if len(comm) > 15 {
		comm = comm[:15] // the kernel's comm limit, which pgrep -x matches
	}
	uid := homeFileOwner(homeDir)
	out, err := mgr.ExecCommand(fmt.Sprintf(
		"if tmux has-session -t %s 2>/dev/null || pgrep -x %s >/dev/null; then echo live; else echo idle; fi",
		TmuxSessionTarget(containerName), comm,
	), container.ExecCommandOptions{User: &uid, Capture: true})
	return err != nil || strings.TrimSpace(out) != "idle"
}

// savedToolMemory returns the tool's memory paths and the directory the saved
// session holds its config in. paths is empty when the tool declares none, so
// there is nothing to clear or restore; saved is empty when the saved session
// holds none of the memory paths: no config dir, a save stopped before the
// tool wrote memory, or a save that cannot be read. Every path is checked
// before the answer: one that cannot be opened for any reason other than not
// existing, or that is neither a regular file nor a directory, counts as
// holding none, so a failed check never leads to a removal. restoreToolMemory
// and the resume phase share this rule: the phase must not clear the
// container's memory before knowing the saved session holds data to put back.
func savedToolMemory(sessionsDir, resumeID string, t tool.Tool) (paths []string, saved string) {
	tmp, ok := t.(tool.ToolWithMemoryPaths)
	if !ok || t.ConfigDirName() == "" {
		return nil, ""
	}
	paths = tmp.MemoryPaths()
	if len(paths) == 0 {
		return nil, ""
	}
	dir := filepath.Join(sessionsDir, resumeID, t.ConfigDirName())
	found := false
	for _, p := range paths {
		// O_NONBLOCK: a FIFO in a damaged save would block a plain open.
		f, err := os.OpenFile(filepath.Join(dir, p), os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return paths, ""
		}
		info, serr := f.Stat()
		f.Close()
		// Only what the restore's push can read back: it opens its source
		// plainly, so a FIFO would block it after the container is cleared.
		if serr != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
			return paths, ""
		}
		found = true
	}
	if found {
		return paths, dir
	}
	return paths, ""
}

// restoreToolMemory pushes the tool's memory paths (tool.ToolWithMemoryPaths)
// from a saved session back into the container's config dir, leaving every
// other file there as it is.
func restoreToolMemory(mgr container.ContainerManager, resumeID, homeDir, sessionsDir string, t tool.Tool, logger func(string)) error {
	paths, saved := savedToolMemory(sessionsDir, resumeID, t)
	if len(paths) == 0 {
		return nil
	}
	if saved == "" {
		return fmt.Errorf("no saved session data found for %s", resumeID)
	}
	dir := filepath.Join(homeDir, t.ConfigDirName())
	// A memory path, or a path below one, may be a user mount (#1232).
	mounts, err := guestMountPoints(mgr, dir)
	if err != nil {
		logger(fmt.Sprintf("Warning: Could not read the container's mounts: %v", err))
	}
	restored := 0
	var heals []string
	var pushErr error
	for _, p := range paths {
		src := filepath.Join(saved, p)
		info, err := os.Stat(src)
		if err != nil {
			continue
		}
		dest := filepath.Join(dir, p)
		switch {
		case info.IsDir():
			err = pushSkippingMounts(mgr, src, dest, homeDir, mounts)
		case isMountPoint(dest, mounts):
			continue
		default:
			err = pushHomeFile(mgr, src, dest, homeDir, "")
		}
		if err != nil {
			pushErr = fmt.Errorf("failed to restore %s: %w", p, err)
			break
		}
		restored++
		if cmd := healExistingCmd(dest, homeDir, ""); cmd != "" {
			heals = append(heals, cmd)
		}
	}
	// The push sets the owner only of entries in the saved tree; others
	// already under these paths are fixed here, in one exec for all paths.
	if len(heals) > 0 {
		if _, err := mgr.ExecCommand(strings.Join(heals, " && "), container.ExecCommandOptions{}); err != nil && pushErr == nil {
			return fmt.Errorf("failed to set ownership of restored memory: %w", err)
		}
	}
	if pushErr != nil {
		return pushErr
	}
	logger(fmt.Sprintf("Restored %d memory path(s) of %s from session %s", restored, t.Name(), resumeID))
	return nil
}

// sessionMarkFile names the per-tool file in the container's home recording
// which session the tool's memory in the container belongs to. A fresh
// resume trusts it to tell whose memory the container holds: only the
// session it names can have written it. The mark moves only when a launch
// makes the memory its own - by clearing it, restoring a saved copy over
// it, or creating the container - so a launch that touches no memory (a
// plain run, an attach, a keep-mode session) never takes the mark away
// from the owner of the memory that is there. It is per tool because
// memory paths are per tool: one tool's session must not answer for
// another tool's memory. The name embeds the config dir, which a declared
// tool's Validate limits to shell-safe characters; slashes collapse to
// dashes so the file always sits directly in the home. An empty mark (a
// clear that died before writing its new owner) names nobody: a fresh
// resume reads it as another session's memory with no owner to save for
// and clears it; a missing mark is different: it means no launch of a coi
// that writes marks has cleared, restored or created the container yet,
// e.g. a container from before marks existed.
func sessionMarkFile(t tool.Tool) string {
	return ".coi-last-session." + strings.ReplaceAll(strings.TrimPrefix(t.ConfigDirName(), "."), "/", "-")
}

// markSessionInContainer records sessionID as the owner of the tool memory
// the mark file names.
func markSessionInContainer(mgr container.ContainerManager, homeDir, sessionID, markName string) error {
	if ValidateSessionID(sessionID) != nil {
		return fmt.Errorf("invalid session id %q", sessionID)
	}
	uid := homeFileOwner(homeDir)
	_, err := mgr.ExecCommand(fmt.Sprintf("printf %%s %s > %s", sessionID, filepath.Join(homeDir, markName)),
		container.ExecCommandOptions{User: &uid, Capture: true})
	return err
}

// displacedMemory is what containerMemoryNewer learns about the tool memory
// a fresh resume is about to clear: the session it belongs to, and how new
// it is. owner is empty when the memory is the resumed session's own or
// names no safe session id. newest is the newest mtime under the memory
// paths and newestKnown says the probe measured it; when it did not (no
// mark, or a find that failed), the caller weighs the age itself before
// saving.
type displacedMemory struct {
	owner       string
	newest      time.Time
	newestKnown bool
}

// containerMemoryNewer decides whether a fresh resume keeps the tool's
// memory in the container instead of clearing it and restoring the saved
// copy. The memory counts as the resumed session's when the per-tool mark
// names it: the mark moved to the session that last cleared, restored or
// created the container, so only that session can own the memory there.
// With the mark proving it the session's, the memory counts as newer when
// some file under one of the tool's memory paths is newer than the time
// the memory and the saved copy last matched - metadata's
// memory_matched_at, advanced only by a full save or a restore and carried
// across a resume that keeps, so kept turns stay newer than it across
// crashes; a session saved before that was tracked falls back to its
// saved_at. find compares fractional seconds, so the threshold keeps its
// fraction: a restore's push finishes before its match time is stamped,
// and a turn written right after a save is already newer. Without a mark
// the age alone decides what is plausible: newer memory is kept when the
// saved metadata names this very container and no newer saved session of
// the tool names it either (a container from before marks existed, holding
// this session's own turns), and restored otherwise (a later session's
// memory, or one from another container's session, cannot hold this
// session's turns, and clearing it is what fresh means - after
// saveDisplacedMemory has saved that later session's unsaved copy first).
// An unreadable mark or age counts as keeping: as in savedToolMemory, a
// check that cannot confirm must not clear the container. known is false
// when the keep rests on an unreadable or missing mark rather than on
// proof. disp names the session the cleared memory belongs to, set only
// when keep is false: the mark's id for notowner (with the newest memory
// mtime, so the caller can weigh it on the host), the newest saved session
// naming the container for the no-mark verdicts; empty when the memory is
// the resumed session's own or names no safe session id.
func containerMemoryNewer(mgr containerCommandRunner, homeDir, sessionsDir, resumeID, containerName string, t tool.Tool) (keep, known bool, disp displacedMemory) {
	tmp, ok := t.(tool.ToolWithMemoryPaths)
	if !ok {
		return false, true, displacedMemory{}
	}
	if ValidateSessionID(resumeID) != nil {
		return true, false, displacedMemory{}
	}
	md, err := LoadSessionMetadata(filepath.Join(sessionsDir, resumeID, "metadata.json"))
	if err != nil {
		return true, false, displacedMemory{}
	}
	matched, fromMatched, err := memoryMatchTime(md)
	if err != nil {
		return true, false, displacedMemory{}
	}
	dir := filepath.Join(homeDir, t.ConfigDirName())
	paths := make([]string, 0, len(tmp.MemoryPaths()))
	for _, p := range tmp.MemoryPaths() {
		paths = append(paths, filepath.Join(dir, p))
	}
	uid := homeFileOwner(homeDir)
	out, err := mgr.ExecCommand(containerMemoryNewerProbe(paths, filepath.Join(homeDir, sessionMarkFile(t)), resumeID, matched),
		container.ExecCommandOptions{User: &uid, Capture: true})
	if err != nil {
		return true, false, displacedMemory{}
	}
	// The keep may have weighed the saved_at fallback: record it as the
	// match time, or a second crash would compare against a saved_at this
	// resume has already moved on from.
	keepNewer := func() (bool, bool, displacedMemory) {
		if !fromMatched {
			if err := carryMemoryMatched(sessionsDir, resumeID, matched); err != nil {
				return true, false, displacedMemory{}
			}
		}
		return true, true, displacedMemory{}
	}
	// unmarkedOwner is the newest saved session of the tool naming this
	// container, when it is not the resumed one: without a mark it is the
	// only plausible owner of the memory there, and its id must be safe
	// before a later probe puts it in a container command.
	unmarkedOwner := func() string {
		o := newestSessionForContainer(filepath.Dir(sessionsDir), []tool.Tool{t}, containerName)
		if o.id == "" || o.id == resumeID || ValidateSessionID(o.id) != nil {
			return ""
		}
		return o.id
	}
	out = strings.TrimSpace(out)
	switch {
	case out == "newer":
		return keepNewer()
	case out == "nomark", out == "nomarkolder":
		owner := unmarkedOwner()
		if md.ContainerName != containerName || owner != "" {
			return false, true, displacedMemory{owner: owner}
		}
		if out == "nomarkolder" {
			// Nothing newer than this session's match time and no other
			// session names the container: the memory is this session's
			// own from before the save, so the clear loses nothing.
			return false, true, displacedMemory{}
		}
		// The keep rests on the age and the metadata naming this very
		// container, not on a mark: say the check could not compare.
		if !fromMatched {
			if err := carryMemoryMatched(sessionsDir, resumeID, matched); err != nil {
				return true, false, displacedMemory{}
			}
		}
		return true, false, displacedMemory{}
	case out == "older":
		return false, true, displacedMemory{}
	case out == "notowner":
		return false, true, displacedMemory{}
	case strings.HasPrefix(out, "notowner "):
		// The mark names another session and the probe printed its newest
		// memory mtime: two fields (id and mtime) when the find measured
		// it, one (id alone) when it found nothing or failed. A mark with
		// any other shape is not a safe id and owns nothing to save for.
		rest := strings.TrimPrefix(out, "notowner ")
		disp := displacedMemory{}
		if f := strings.Fields(rest); len(f) == 2 {
			disp.owner = f[0]
			if newest, ok := parseProbeMtime(f[1]); ok {
				disp.newest, disp.newestKnown = newest, true
			}
		} else {
			disp.owner = rest
		}
		if ValidateSessionID(disp.owner) != nil {
			return false, true, displacedMemory{}
		}
		return false, true, disp
	}
	return true, false, displacedMemory{}
}

// memoryMatchTime returns when the container's memory and the session's
// saved copy last matched: metadata's memory_matched_at, stamped by every
// full save and every restore and carried across a resume that kept; the
// second result says whether it came from there. A session saved before
// that was tracked falls back to saved_at - a full save wrote it at the
// moment it pulled the copy - and a keep records the fallback as the match
// time (carryMemoryMatched).
func memoryMatchTime(md *SessionMetadata) (time.Time, bool, error) {
	if md.MemoryMatchedAt != "" {
		if t, err := time.Parse(time.RFC3339, md.MemoryMatchedAt); err == nil {
			return t, true, nil
		}
	}
	t, err := time.Parse(time.RFC3339, md.SavedAt)
	if err != nil {
		return time.Time{}, false, err
	}
	return t, false, nil
}

// containerMemoryNewerProbe is the in-container check of
// containerMemoryNewer. It first reads the mark: unreadable prints unknown;
// present and naming another session prints notowner, the mark content and
// the newest mtime under the memory paths (an empty mark, the one a clear
// left behind, prints notowner alone; the mtime is left empty when nothing
// was found or find failed on a path that exists, so a partly unreadable
// memory is never mistaken for a dated one - a missing path is normal and
// does not count); missing prints nothing yet - the age decides, and a newer
// memory then prints nomark instead of newer. Then it weighs the tool's
// memory paths against the threshold, printing newer (or nomark) when any
// file is newer, older (or nomarkolder) when none is (or no path exists),
// and unknown when a find itself failed. The notowner mtime lets the caller
// weigh that memory against its owner's match time on the host instead of
// paying a second exec for it: the walk costs no more here, because the
// second probe already walked every file when none was newer. The mark
// content travels through printf, not echo: dash expands backslashes in echo
// arguments. The paths are home + config dir + memory paths, shell-safe by
// Validate like clearToolMemory's, and the session id is shell-safe by
// ValidateSessionID, so no shell-quoting is needed. find compares fractional
// seconds (GNU findutils 4.10), so the threshold keeps its fraction, and
// LC_ALL=C keeps %T@ and sort on a plain '.' decimal point.
func containerMemoryNewerProbe(paths []string, markPath, resumeID string, threshold time.Time) string {
	return fmt.Sprintf(
		"if [ ! -e %s ]; then v=nomark; o=nomarkolder; else m=$(cat %s 2>/dev/null) || { echo unknown; exit; }; [ \"$m\" = %s ] || { n=\"\"; fp=\"\"; for p in %s; do [ -e \"$p\" ] && fp=\"$fp $p\"; done; if [ -n \"$fp\" ]; then mo=$(LC_ALL=C find $fp -printf '%%T@\\n' 2>/dev/null) && n=$(printf '%%s\\n' \"$mo\" | LC_ALL=C sort -n | tail -n1); fi; printf '%%s %%s %%s\\n' notowner \"$m\" \"$n\"; exit; }; v=newer; o=older; fi; for p in %s; do [ -e \"$p\" ] || continue; x=$(find \"$p\" -newermt '@%s' -print -quit 2>/dev/null) || { echo unknown; exit; }; [ -n \"$x\" ] && { echo $v; exit; }; done; echo $o",
		markPath, markPath, resumeID, strings.Join(paths, " "), strings.Join(paths, " "), formatProbeTime(threshold))
}

// parseProbeMtime reads the newest-mtime field the probe prints with
// notowner: find's %T@, whole seconds plus a fractional part of any length.
func parseProbeMtime(s string) (time.Time, bool) {
	secStr, frac, _ := strings.Cut(s, ".")
	sec, err := strconv.ParseInt(secStr, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	var nanos int64
	if len(frac) > 9 {
		frac = frac[:9]
	}
	if frac != "" {
		if nanos, err = strconv.ParseInt(frac+strings.Repeat("0", 9-len(frac)), 10, 64); err != nil {
			return time.Time{}, false
		}
	}
	return time.Unix(sec, nanos), true
}

// formatProbeTime renders t for find's -newermt '@...': whole seconds plus
// a nine-digit fraction, which GNU find compares exactly.
func formatProbeTime(t time.Time) string {
	return fmt.Sprintf("%d.%09d", t.Unix(), t.Nanosecond())
}

// setupCLIConfig copies tool config directory and injects sandbox settings. It
// returns the host files it copied in (the tool's essential config files and
// state file, e.g. Claude's .credentials.json and .claude.json), even on error,
// for the grants report. Each file lands in one push, owned by the session
// user: a file merged with sandbox settings is pushed only as merged.
func setupCLIConfig(mgr container.ContainerManager, hostCLIConfigPath, homeDir string, tcf tool.ToolWithConfigDirFiles, logger func(string)) (copied []CredentialEntry, err error) {
	configDirName := tcf.ConfigDirName()
	stateDir := filepath.Join(homeDir, configDirName)
	essentialFiles, stateFile := toolHostFiles(hostCLIConfigPath, homeDir, tcf)
	sandboxSettings := tcf.GetSandboxSettings()
	sandboxTarget := tcf.SandboxSettingsFileName()
	settingsPath := filepath.Join(stateDir, sandboxTarget)

	// A push sets the owner only of a file it creates, so after this every
	// file is owned correctly, even if setup aborts. The heal skips mount
	// points and only warns on a path it cannot fix: a user [[mounts]] entry
	// under the config dir (e.g. ~/.claude/skills read-only) must not stop
	// the login files being copied in (#1232).
	logger(fmt.Sprintf("Creating %s directory in container...", configDirName))
	prepare := appendCmdOps(seedDirOps([]string{stateDir}, essentialFiles, homeDir),
		healOrWarnCmd(stateDir, homeDir, ""),
		healOrWarnCmd(stateFile.ContainerPath, homeDir, ""))
	out, err := runGuestOpsOutput(mgr, prepare, container.ExecCommandOptions{})
	if err != nil {
		return copied, fmt.Errorf("failed to create %s directory: %w", configDirName, err)
	}
	for _, p := range healFailures(out) {
		logger(fmt.Sprintf("Warning: Failed to set the owner of existing %s", p))
	}

	logger(fmt.Sprintf("Copying essential CLI config files from %s", hostCLIConfigPath))
	var settingsFile *CredentialEntry
	for _, f := range essentialFiles {
		if len(sandboxSettings) > 0 && f.ContainerPath == settingsPath {
			// Pushed once below, merged with the sandbox settings.
			if _, err := os.Stat(f.HostPath); err == nil {
				settingsFile = &f
			}
			continue
		}
		// Same seeding primitive as [[credentials]] entries (see
		// setup_credentials.go), so the builtin-tool and generic copy paths
		// cannot drift.
		if seedHostFile(mgr, f.HostPath, f.ContainerPath, homeDir, "", logger) {
			copied = append(copied, f)
		}
	}

	owner := homeFileOwner(homeDir)

	// Get sandbox settings from tool and merge into sandbox target file if needed
	if len(sandboxSettings) > 0 {
		logger(fmt.Sprintf("Merging sandbox settings into %s...", sandboxTarget))

		var existingContent []byte
		if hostCLIConfigPath != "" {
			hostFilePath := filepath.Join(hostCLIConfigPath, sandboxTarget)
			if content, err := os.ReadFile(hostFilePath); err == nil {
				existingContent = content
			}
		}

		merged, parseErr, err := mergeJSONSettings(existingContent, sandboxSettings)
		if parseErr != nil {
			logger(fmt.Sprintf("Warning: Existing %s has invalid JSON, overwriting with sandbox settings: %v", sandboxTarget, parseErr))
		}
		if err != nil {
			return copied, fmt.Errorf("failed to merge sandbox settings: %w", err)
		}
		if err := mgr.CreateFileWithOwner(settingsPath, string(merged), owner, owner, "0600"); err != nil {
			// e.g. settings.json mounted read-only: the rest of the config
			// (the state file below) is still copied in.
			logger(fmt.Sprintf("Warning: Failed to write %s, sandbox settings not applied: %v", sandboxTarget, err))
		} else {
			if settingsFile != nil {
				copied = append(copied, *settingsFile)
			}
			logger(fmt.Sprintf("%s config copied and sandbox settings merged into %s", tcf.Name(), sandboxTarget))
		}
	} else {
		logger(fmt.Sprintf("%s config copied (no sandbox settings needed)", tcf.Name()))
	}

	// Copy and modify tool state config file (e.g., .claude.json)
	// This is a sibling file next to the config directory — only some tools use it
	stateConfigFilename := tcf.StateConfigFileName()
	if stateConfigFilename == "" {
		return copied, nil
	}

	stateConfigPath := stateFile.HostPath
	logger(fmt.Sprintf("Checking for %s at: %s", stateConfigFilename, stateConfigPath))

	if info, err := os.Stat(stateConfigPath); err == nil {
		logger(fmt.Sprintf("Found %s (size: %d bytes), copying to container...", stateConfigFilename, info.Size()))
		stateJsonDest := stateFile.ContainerPath

		var merged []byte
		if len(sandboxSettings) > 0 {
			logger(fmt.Sprintf("Injecting sandbox settings into %s...", stateConfigFilename))
			merged = mergedStateConfig(tcf, stateConfigPath, sandboxSettings, logger)
		}
		if err := pushMergedHostFile(mgr, stateConfigPath, stateJsonDest, homeDir, merged, logger); err != nil {
			// e.g. ~/.claude.json mounted read-only: the rest of the config is
			// in, so this is a warning for the one file, as on resume.
			logger(fmt.Sprintf("Warning: Failed to copy %s: %v", stateConfigFilename, err))
			return copied, nil
		}
		logger(fmt.Sprintf("%s copied to %s", stateConfigFilename, stateJsonDest))
		copied = append(copied, stateFile)
		logger(fmt.Sprintf("%s setup complete", stateConfigFilename))
	} else if os.IsNotExist(err) {
		// Host file doesn't exist, but we may still need to create it in the container
		// to inject sandbox settings (e.g., effort level for Claude)
		if len(sandboxSettings) > 0 {
			logger(fmt.Sprintf("%s not found on host, creating in container with sandbox settings...", stateConfigFilename))
			stateJsonDest := filepath.Join(homeDir, stateConfigFilename)

			merged, _, err := mergeJSONSettings(nil, sandboxSettings)
			if err != nil {
				logger(fmt.Sprintf("Warning: Failed to build JSON from settings: %v", err))
			} else if err := mgr.CreateFileWithOwner(stateJsonDest, string(merged), owner, owner, "0600"); err != nil {
				logger(fmt.Sprintf("Warning: Failed to create %s: %v", stateConfigFilename, err))
			} else {
				logger(fmt.Sprintf("Created %s with sandbox settings", stateConfigFilename))
			}
		} else {
			logger(fmt.Sprintf("%s not found at %s and no sandbox settings needed, skipping", stateConfigFilename, stateConfigPath))
		}
	} else {
		return copied, fmt.Errorf("failed to check %s: %w", stateConfigFilename, err)
	}

	return copied, nil
}

// mergedStateConfig returns the host state config file (e.g. .claude.json)
// merged with the sandbox settings, or nil (after a warning) when it cannot be
// read or merged, so the caller pushes the host file as it is.
func mergedStateConfig(tcf tool.ToolWithConfigDirFiles, hostPath string, sandboxSettings map[string]interface{}, logger func(string)) []byte {
	name := filepath.Base(hostPath)
	hostContent, err := os.ReadFile(hostPath)
	if err != nil {
		logger(fmt.Sprintf("Warning: Failed to read host %s: %v", name, err))
		return nil
	}
	merged, parseErr, err := mergeJSONSettings(hostContent, withStateSettings(tcf, hostContent, sandboxSettings))
	if parseErr != nil {
		logger(fmt.Sprintf("Warning: Host %s has invalid JSON, overwriting with sandbox settings: %v", name, parseErr))
	}
	if err != nil {
		logger(fmt.Sprintf("Warning: Failed to merge settings into %s: %v", name, err))
		return nil
	}
	return merged
}
