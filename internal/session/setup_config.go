package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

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

	// Push config directory to container
	// PushDirectory extracts the parent from the path and pushes to create the directory there
	// So we pass the full destination path where the config dir should end up
	destConfigPath := filepath.Join(homeDir, configDirName)
	if err := mgr.PushDirectory(sourceConfigDir, destConfigPath); err != nil {
		return false, fmt.Errorf("failed to push %s directory: %w", configDirName, err)
	}

	// Fix ownership if running as non-root user
	if homeDir != "/root" {
		statePath := destConfigPath
		if err := mgr.Chown(statePath, container.CodeUID, container.CodeUID); err != nil {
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
			if err := mgr.PushFile(f.HostPath, f.ContainerPath); err != nil {
				logger(fmt.Sprintf("  - Warning: Failed to copy %s: %v", filepath.Base(f.ContainerPath), err))
			} else {
				copied = append(copied, f)
			}
		}
	}

	// Inject sandbox settings into the tool's sandbox target file
	sandboxSettings := tcf.GetSandboxSettings()
	if len(sandboxSettings) > 0 {
		sandboxTarget := tcf.SandboxSettingsFileName()
		settingsPath := filepath.Join(stateDir, sandboxTarget)
		logger(fmt.Sprintf("Refreshing sandbox settings in %s...", sandboxTarget))

		// Read existing file from container (may have been modified in-container)
		var existingContent []byte
		if content, err := readContainerFile(mgr, settingsPath); err == nil {
			existingContent = content
		}

		merged, parseErr, err := mergeJSONSettings(existingContent, sandboxSettings)
		if parseErr != nil {
			logger(fmt.Sprintf("Warning: Existing %s has invalid JSON, overwriting with sandbox settings: %v", sandboxTarget, parseErr))
		}
		if err != nil {
			logger(fmt.Sprintf("Warning: Failed to merge sandbox settings: %v", err))
		} else if err := mgr.CreateFile(settingsPath, string(merged)); err != nil {
			logger(fmt.Sprintf("Warning: Failed to write %s: %v", sandboxTarget, err))
		}
	}

	// Copy and refresh tool state config file (e.g., .claude.json) — only if tool uses one
	stateConfigFilename := tcf.StateConfigFileName()
	if stateConfigFilename != "" && hostCLIConfigPath != "" {
		stateConfigPath := stateFile.HostPath

		if _, err := os.Stat(stateConfigPath); err == nil {
			logger(fmt.Sprintf("Copying %s for session resume...", stateConfigFilename))
			stateJsonDest := stateFile.ContainerPath
			pushErr := mgr.PushFile(stateConfigPath, stateJsonDest)
			if pushErr != nil {
				logger(fmt.Sprintf("Warning: Failed to copy %s: %v", stateConfigFilename, pushErr))
			} else {
				copied = append(copied, stateFile)
			}
			if pushErr == nil && len(sandboxSettings) > 0 {
				// Inject sandbox settings into state config too
				logger(fmt.Sprintf("Injecting sandbox settings into %s...", stateConfigFilename))
				// Read from host file (we just pushed it, so host is source of truth)
				hostContent, err := os.ReadFile(stateConfigPath)
				if err != nil {
					logger(fmt.Sprintf("Warning: Failed to read host %s: %v", stateConfigFilename, err))
				} else {
					merged, parseErr, err := mergeJSONSettings(hostContent, withStateSettings(tcf, hostContent, sandboxSettings))
					if parseErr != nil {
						logger(fmt.Sprintf("Warning: Host %s has invalid JSON, overwriting with sandbox settings: %v", stateConfigFilename, parseErr))
					}
					if err != nil {
						logger(fmt.Sprintf("Warning: Failed to merge settings into %s: %v", stateConfigFilename, err))
					} else if err := mgr.CreateFile(stateJsonDest, string(merged)); err != nil {
						logger(fmt.Sprintf("Warning: Failed to write %s: %v", stateConfigFilename, err))
					}
				}
			}
		}
	}

	// Fix ownership recursively (matching setupCLIConfig pattern)
	if homeDir != "/root" {
		chownCmd := fmt.Sprintf("chown -R %d:%d %s", container.CodeUID, container.CodeUID, stateDir)
		if _, err := mgr.ExecCommand(chownCmd, container.ExecCommandOptions{Capture: true}); err != nil {
			logger(fmt.Sprintf("Warning: Failed to set %s directory ownership: %v", configDirName, err))
		}

		// Also fix state config file ownership if it was copied
		if stateConfigFilename != "" && hostCLIConfigPath != "" {
			stateJsonDest := filepath.Join(homeDir, stateConfigFilename)
			if err := mgr.Chown(stateJsonDest, container.CodeUID, container.CodeUID); err != nil {
				logger(fmt.Sprintf("Warning: Failed to set %s ownership: %v", stateConfigFilename, err))
			}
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
// (err == nil) if any essential file exists. Paths are coi-controlled (home +
// config dir + fixed filenames), so no shell-quoting is needed.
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

// clearToolMemory removes the tool's memory files (tool.ToolWithMemoryPaths)
// from the container, so a new session starts without the history of earlier
// ones while the rest of the container stays. It runs as the session user (the
// code user, root only for a /root home): the paths sit in a dir the agent
// controls, and root would follow a planted symlink out of it. Paths are
// coi-controlled (home + config dir + fixed names), so no shell-quoting is
// needed. Saved sessions on the host are not touched. It reports whether it
// ran the removal (false for a tool without memory paths), not whether any
// path existed: rm -rf of a missing path succeeds.
func clearToolMemory(mgr containerCommandRunner, homeDir string, t tool.Tool, logger func(string)) (bool, error) {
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
	logger(fmt.Sprintf("Starting %s without memory of earlier sessions ([tool] memory = \"fresh\")", t.Name()))
	uid := homeFileOwner(homeDir)
	if _, err := mgr.ExecCommand("rm -rf -- "+strings.Join(args, " "), container.ExecCommandOptions{User: &uid, Capture: true}); err != nil {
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

// restoreToolMemory pushes the tool's memory paths (tool.ToolWithMemoryPaths)
// from a saved session back into the container's config dir, leaving every
// other file there as it is.
func restoreToolMemory(mgr container.ContainerManager, resumeID, homeDir, sessionsDir string, t tool.Tool, logger func(string)) error {
	tmp, ok := t.(tool.ToolWithMemoryPaths)
	if !ok || t.ConfigDirName() == "" {
		return nil
	}
	saved := filepath.Join(sessionsDir, resumeID, t.ConfigDirName())
	if info, err := os.Stat(saved); err != nil || !info.IsDir() {
		return fmt.Errorf("no saved session data found for %s", resumeID)
	}
	dir := filepath.Join(homeDir, t.ConfigDirName())
	restored := 0
	for _, p := range tmp.MemoryPaths() {
		src := filepath.Join(saved, p)
		info, err := os.Stat(src)
		if err != nil {
			continue
		}
		dest := filepath.Join(dir, p)
		if info.IsDir() {
			err = mgr.PushDirectory(src, dest)
		} else {
			err = mgr.PushFile(src, dest)
		}
		if err != nil {
			return fmt.Errorf("failed to restore %s: %w", p, err)
		}
		if homeDir != "/root" {
			if err := mgr.Chown(dest, container.CodeUID, container.CodeUID); err != nil {
				return fmt.Errorf("failed to set ownership of %s: %w", p, err)
			}
		}
		restored++
	}
	logger(fmt.Sprintf("Restored %d memory path(s) of %s from session %s", restored, t.Name(), resumeID))
	return nil
}

// setupCLIConfig copies tool config directory and injects sandbox settings. It
// returns the host files it copied in (the tool's essential config files and
// state file, e.g. Claude's .credentials.json and .claude.json), even on error,
// for the grants report.
func setupCLIConfig(mgr container.ContainerManager, hostCLIConfigPath, homeDir string, tcf tool.ToolWithConfigDirFiles, logger func(string)) (copied []CredentialEntry, err error) {
	configDirName := tcf.ConfigDirName()
	stateDir := filepath.Join(homeDir, configDirName)

	// Create config directory in container
	logger(fmt.Sprintf("Creating %s directory in container...", configDirName))
	if _, err := mgr.ExecCommand(homeMkdirCmd(stateDir, homeDir), container.ExecCommandOptions{Capture: true}); err != nil {
		return copied, fmt.Errorf("failed to create %s directory: %w", configDirName, err)
	}

	essentialFiles, stateFile := toolHostFiles(hostCLIConfigPath, homeDir, tcf)
	sandboxTarget := tcf.SandboxSettingsFileName()

	logger(fmt.Sprintf("Copying essential CLI config files from %s", hostCLIConfigPath))
	for _, f := range essentialFiles {
		// Same seeding primitive as [[credentials]] entries (see
		// setup_credentials.go), so the builtin-tool and generic copy paths
		// cannot drift. The per-file chown is new here but strictly safer:
		// files are correctly owned even if setup aborts before the
		// recursive config-dir chown below.
		ok, err := seedHostFile(mgr, f.HostPath, f.ContainerPath, homeDir, "", logger)
		if err != nil {
			return copied, err
		}
		if ok {
			copied = append(copied, f)
		}
	}

	// Get sandbox settings from tool and merge into sandbox target file if needed
	sandboxSettings := tcf.GetSandboxSettings()
	if len(sandboxSettings) > 0 {
		settingsPath := filepath.Join(stateDir, sandboxTarget)
		logger(fmt.Sprintf("Merging sandbox settings into %s...", sandboxTarget))

		// Read host file if it exists (just copied in the essential files loop)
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
		if err := mgr.CreateFile(settingsPath, string(merged)); err != nil {
			return copied, fmt.Errorf("failed to write %s: %w", sandboxTarget, err)
		}
		logger(fmt.Sprintf("%s config copied and sandbox settings merged into %s", tcf.Name(), sandboxTarget))
	} else {
		logger(fmt.Sprintf("%s config copied (no sandbox settings needed)", tcf.Name()))
	}

	// Copy and modify tool state config file (e.g., .claude.json)
	// This is a sibling file next to the config directory — only some tools use it
	stateConfigFilename := tcf.StateConfigFileName()
	if stateConfigFilename == "" {
		// Fix ownership of config directory and return
		if homeDir != "/root" {
			chownCmd := fmt.Sprintf("chown -R %d:%d %s", container.CodeUID, container.CodeUID, stateDir)
			if _, err := mgr.ExecCommand(chownCmd, container.ExecCommandOptions{Capture: true}); err != nil {
				return copied, fmt.Errorf("failed to set %s directory ownership: %w", configDirName, err)
			}
		}
		return copied, nil
	}

	stateConfigPath := stateFile.HostPath
	logger(fmt.Sprintf("Checking for %s at: %s", stateConfigFilename, stateConfigPath))

	if info, err := os.Stat(stateConfigPath); err == nil {
		logger(fmt.Sprintf("Found %s (size: %d bytes), copying to container...", stateConfigFilename, info.Size()))
		stateJsonDest := stateFile.ContainerPath

		// Push the file to container
		if err := mgr.PushFile(stateConfigPath, stateJsonDest); err != nil {
			return copied, fmt.Errorf("failed to copy %s: %w", stateConfigFilename, err)
		}
		logger(fmt.Sprintf("%s copied to %s", stateConfigFilename, stateJsonDest))
		copied = append(copied, stateFile)

		// Inject sandbox settings if tool provides them
		if len(sandboxSettings) > 0 {
			logger(fmt.Sprintf("Injecting sandbox settings into %s...", stateConfigFilename))
			// Read from host file (we just pushed it, so host is source of truth)
			hostContent, err := os.ReadFile(stateConfigPath)
			if err != nil {
				logger(fmt.Sprintf("Warning: Failed to read host %s: %v", stateConfigFilename, err))
			} else {
				merged, parseErr, err := mergeJSONSettings(hostContent, withStateSettings(tcf, hostContent, sandboxSettings))
				if parseErr != nil {
					logger(fmt.Sprintf("Warning: Host %s has invalid JSON, overwriting with sandbox settings: %v", stateConfigFilename, parseErr))
				}
				if err != nil {
					logger(fmt.Sprintf("Warning: Failed to merge settings into %s: %v", stateConfigFilename, err))
				} else if err := mgr.CreateFile(stateJsonDest, string(merged)); err != nil {
					logger(fmt.Sprintf("Warning: Failed to write %s: %v", stateConfigFilename, err))
				} else {
					logger(fmt.Sprintf("Successfully injected sandbox settings into %s", stateConfigFilename))
				}
			}
		}

		// Fix ownership if running as non-root user
		if homeDir != "/root" {
			if err := mgr.Chown(stateJsonDest, container.CodeUID, container.CodeUID); err != nil {
				return copied, fmt.Errorf("failed to set %s ownership: %w", stateConfigFilename, err)
			}
		}

		// Fix ownership of entire config directory recursively
		if homeDir != "/root" {
			logger(fmt.Sprintf("Fixing ownership of entire %s directory to %d:%d", configDirName, container.CodeUID, container.CodeUID))
			chownCmd := fmt.Sprintf("chown -R %d:%d %s", container.CodeUID, container.CodeUID, stateDir)
			if _, err := mgr.ExecCommand(chownCmd, container.ExecCommandOptions{Capture: true}); err != nil {
				return copied, fmt.Errorf("failed to set %s directory ownership: %w", configDirName, err)
			}
		}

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
			} else {
				if err := mgr.CreateFile(stateJsonDest, string(merged)); err != nil {
					logger(fmt.Sprintf("Warning: Failed to create %s: %v", stateConfigFilename, err))
				} else {
					logger(fmt.Sprintf("Created %s with sandbox settings", stateConfigFilename))
				}

				// Fix ownership if running as non-root user
				if homeDir != "/root" {
					if err := mgr.Chown(stateJsonDest, container.CodeUID, container.CodeUID); err != nil {
						logger(fmt.Sprintf("Warning: Failed to set %s ownership: %v", stateConfigFilename, err))
					}
				}
			}
		} else {
			logger(fmt.Sprintf("%s not found at %s and no sandbox settings needed, skipping", stateConfigFilename, stateConfigPath))
		}
	} else {
		return copied, fmt.Errorf("failed to check %s: %w", stateConfigFilename, err)
	}

	return copied, nil
}
