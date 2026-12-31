package session

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// 9 / 9.5 When resuming: restore session data if the container was recreated,
// inject fresh credentials, and refresh configured [[credentials]].
func (st *setupState) phaseResumeRestore(_ context.Context) (Teardown, error) {
	// Skip if tool uses ENV-based auth (no config directory)
	if st.opts.ResumeFromID != "" && st.opts.Tool != nil && st.opts.Tool.ConfigDirName() != "" {
		// If we launched a new container (not reusing persistent one), restore
		// config from saved session.
		if !st.skipLaunch && st.opts.SessionsDir != "" {
			pushed, err := restoreSessionData(st.result.Manager, st.opts.ResumeFromID, st.result.HomeDir, st.opts.SessionsDir, st.opts.Tool, st.opts.Logger)
			if err != nil {
				st.opts.Logger(fmt.Sprintf("Warning: Could not restore session data: %v", err))
			}
			if pushed {
				st.restoredFiles = restoredToolFiles(st.opts.SessionsDir, st.opts.ResumeFromID, st.result.HomeDir, st.opts.Tool)
			}
			// The container was recreated: its memory is the saved copy now
			// (or the push failed and the next resume retries it, unless the
			// tool has written memory since - that then counts as newer and
			// is kept). The fresh container has no mark: record the resumed
			// session as its memory's owner.
			st.stampMatchedMemory()
			st.markMemoryOwner()
		} else if st.freshMemory() && st.opts.SessionsDir != "" {
			// With [tool] memory = "fresh" the container may hold another
			// session's memory (a later fresh session removed this one's), so
			// put back exactly the resumed session's memory files. The rest of
			// the config dir stays as the later sessions left it.
			if paths, saved := savedToolMemory(st.opts.SessionsDir, st.opts.ResumeFromID, st.opts.Tool); len(paths) > 0 {
				if saved == "" {
					// The saved session holds none of the tool's memory
					// files (coi was killed before its first cleanup wrote
					// any, or the save cannot be read): the container may
					// hold the only copy of the conversation, so keep it and
					// say so instead of clearing it.
					st.opts.Logger(fmt.Sprintf("Warning: No saved memory found for session %s; keeping the memory already in the container", st.opts.ResumeFromID))
				} else {
					keep, known, disp := containerMemoryNewer(st.result.Manager, st.result.HomeDir, st.opts.SessionsDir, st.opts.ResumeFromID, st.result.ContainerName, st.opts.Tool)
					if keep {
						// The mark proves the memory is this session's and it was
						// written after the saved copy last matched (coi died
						// before saving again): restoring the saved copy would
						// drop the turns since, so keep the container's and say so.
						if known {
							st.opts.Logger(fmt.Sprintf("Warning: The container holds memory newer than the saved copy of session %s; keeping the memory already in the container", st.opts.ResumeFromID))
						} else {
							st.opts.Logger(fmt.Sprintf("Warning: Could not compare the container's memory with the saved copy of session %s; keeping the memory already in the container", st.opts.ResumeFromID))
						}
					} else {
						// The memory belongs to another session: a later one
						// that crashed here holds its only unsaved turns in
						// it, so save them there before the clear erases
						// them. A save that cannot finish refuses the launch.
						if err := st.saveDisplacedMemory(disp); err != nil {
							return nil, err
						}
						// The clear takes the old owner's mark down with the
						// memory it erases (same exec): if coi dies before the
						// write below, the empty mark names nobody and the next
						// resume of that old owner restores instead of keeping
						// this session's pushed copy as its own.
						if _, err := clearToolMemory(st.result.Manager, st.result.HomeDir, st.opts.Tool, sessionMarkFile(st.opts.Tool), "", st.opts.Logger); err != nil {
							return nil, err
						}
						if err := restoreToolMemory(st.result.Manager, st.opts.ResumeFromID, st.result.HomeDir, st.opts.SessionsDir, st.opts.Tool, st.opts.Logger); err != nil {
							st.opts.Logger(fmt.Sprintf("Warning: Could not restore session memory: %v", err))
						}
						// The container's memory is the saved copy now (or the
						// push failed and the next resume retries it, unless the
						// tool has written memory since - that then counts as
						// newer and is kept). Write the mark after the push: a
						// memory this session now owns must not answer to the
						// mark's old owner.
						st.stampMatchedMemory()
						st.markMemoryOwner()
					}
				}
			}
		}

		// Always inject fresh credentials/sandbox settings when resuming
		if tcf, ok := st.opts.Tool.(tool.ToolWithConfigDirFiles); ok {
			if st.opts.CLIConfigPath != "" || tcf.AlwaysSetupConfig() {
				copied, err := injectCredentials(st.result.Manager, st.opts.CLIConfigPath, st.result.HomeDir, tcf, st.opts.Logger)
				if err != nil {
					st.opts.Logger(fmt.Sprintf("Warning: Could not inject credentials: %v", err))
				}
				st.toolFiles = copied
			}
		}
	}

	// Refresh/copy configured [[credentials]] entries (catalog bundles and
	// ad-hoc). Independent of which Tool is selected. Re-run on every resume
	// (idempotent) so a rotated host credential stays in sync; on a fresh
	// session it's applied once at phaseSetupCredentials alongside CLI tool config.
	if st.opts.ResumeFromID != "" && st.opts.CredentialConfig != nil && len(st.opts.CredentialConfig.Entries) > 0 {
		st.opts.Logger("Refreshing configured credentials...")
		copied, err := setupCredentials(st.result.Manager, st.result.HomeDir, st.opts.CredentialConfig.Entries, st.opts.Logger)
		if err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Could not refresh credentials: %v", err))
		}
		st.copiedCredentials = copied
	}
	return nil, nil
}

// stampMatchedMemory records that the container's memory and the resumed
// session's saved copy now match, so a later fresh resume weighs the
// container against this moment and not against a saved_at that keeping
// resumes have moved on from (see memoryMatchTime).
func (st *setupState) stampMatchedMemory() {
	if err := stampMemoryMatched(st.opts.SessionsDir, st.opts.ResumeFromID); err != nil {
		st.opts.Logger(fmt.Sprintf("Warning: Could not record the memory match: %v", err))
	}
}

// markMemoryOwner records the resumed session as the owner of the tool
// memory the restore just put in the container (see sessionMarkFile). A
// failed write leaves the mark empty or absent, which every later check
// reads as "not the old owner's" and restores - the safe direction.
func (st *setupState) markMemoryOwner() {
	if st.opts.Tool == nil {
		return
	}
	if _, ok := st.opts.Tool.(tool.ToolWithMemoryPaths); !ok {
		return
	}
	if err := markSessionInContainer(st.result.Manager, st.result.HomeDir, st.opts.ResumeFromID, sessionMarkFile(st.opts.Tool)); err != nil {
		st.opts.Logger(fmt.Sprintf("Warning: Could not record the session in the container: %v", err))
	}
}

// saveDisplacedMemory saves the tool memory a fresh resume is about to
// clear into the session that owns it: a later session that crashed here left
// its only copy of the turns since its last save here, and the clear would
// erase it. disp comes from containerMemoryNewer: disp.owner names that
// session (the container's memory mark, or the newest saved session naming
// the container); empty means nobody owns the memory and there is nothing to
// save. The save goes into owner's own session when its metadata names this
// container; under a fresh id - chosen only once the age check has decided to
// save, so a launch that saves nothing announces no session - when it names
// another one or cannot be read, because that session's saved copy may be
// newer than what stands here and must not be overwritten; and under owner's
// id with this launch's settings when it has no metadata at all. Memory not
// newer than the owner's own match time is already saved: nothing is pulled
// for it. When the first probe measured the memory's newest mtime, that
// comparison runs on the host; only when the age is unknown does a second
// probe weigh it in the container. A save that cannot finish fails the launch
// instead of letting the clear eat the conversation, and takes back what it
// wrote when the owner had no saved copy: the retry must weigh the memory
// against the same threshold as this launch, not against the failed save's
// stamp, or the second resume would trust the partial copy and clear the
// only full one.
func (st *setupState) saveDisplacedMemory(disp displacedMemory) error {
	owner := disp.owner
	if owner == "" || ValidateSessionID(owner) != nil {
		return nil
	}
	tmp, ok := st.opts.Tool.(tool.ToolWithMemoryPaths)
	if !ok {
		return nil
	}
	md, mdErr := LoadSessionMetadata(filepath.Join(st.opts.SessionsDir, owner, "metadata.json"))
	target, persistent, profileName, profileFromDefault, workspace := owner, st.opts.Persistent, st.opts.ProfileName, st.opts.ProfileFromDefault, st.opts.WorkspacePath
	threshold := time.Unix(0, 0)
	freshID := false
	switch {
	case mdErr == nil && md.ContainerName == st.result.ContainerName:
		persistent, profileName, profileFromDefault, workspace = md.Persistent, md.ProfileName, md.ProfileFromDefault, md.Workspace
		if _, saved := savedToolMemory(st.opts.SessionsDir, owner, st.opts.Tool); saved != "" {
			// The owner has a saved copy: only memory newer than its last
			// match holds turns that save never wrote. saved_at is no
			// threshold here - a later start moved it past those turns.
			if matched, _, err := memoryMatchTime(md); err == nil {
				threshold = matched
			}
		}
	case mdErr != nil && os.IsNotExist(mdErr):
		// No metadata: the owner's setup died before its first write, so
		// nothing of the owner's can be overwritten; record what the
		// container holds under the owner's id with this launch's settings.
	default:
		// The owner names another container, or its metadata cannot be
		// read: its saved copy must stay as it is, so this memory goes
		// under a fresh id instead.
		freshID = true
	}
	if disp.newestKnown {
		if !disp.newest.After(threshold) {
			// The owner's saved copy is at least as new as the container's:
			// the clear erases nothing the save does not already hold.
			return nil
		}
	} else {
		// The age is unknown (no mark, or the first probe's find failed):
		// weigh it in the container before deciding to save.
		dir := filepath.Join(st.result.HomeDir, st.opts.Tool.ConfigDirName())
		paths := make([]string, 0, len(tmp.MemoryPaths()))
		for _, p := range tmp.MemoryPaths() {
			paths = append(paths, filepath.Join(dir, p))
		}
		uid := homeFileOwner(st.result.HomeDir)
		out, err := st.result.Manager.ExecCommand(containerMemoryNewerProbe(paths, filepath.Join(st.result.HomeDir, sessionMarkFile(st.opts.Tool)), owner, threshold),
			container.ExecCommandOptions{User: &uid, Capture: true})
		if err == nil {
			if v := strings.TrimSpace(out); v == "older" || v == "nomarkolder" {
				return nil
			}
		}
	}
	if freshID {
		newID, err := GenerateSessionID()
		if err != nil {
			return st.displacedSaveError(owner, md, err)
		}
		st.opts.Logger(fmt.Sprintf("Session %s does not name this container, so its saved copy stays as it is: saving this container's memory under new session %s", owner, newID))
		target = newID
	}
	// What the target held before this save, so a save that does not finish
	// can put it back (undoDisplacedSave): the next resume must weigh the
	// container's memory against the same threshold this one used.
	mdPath := filepath.Join(st.opts.SessionsDir, target, "metadata.json")
	prevMD, prevErr := LoadSessionMetadata(mdPath)
	_, savedCopy := savedToolMemory(st.opts.SessionsDir, target, st.opts.Tool)
	hadCopy := savedCopy != ""
	st.opts.Logger(fmt.Sprintf("Saving the unsaved memory of session %s before clearing it...", owner))
	before := time.Now()
	if err := saveSessionData(st.result.Manager, st.result.ContainerName, target, persistent, profileName, profileFromDefault, workspace, st.opts.SessionsDir, st.opts.Tool, st.opts.Logger, st.sessionDebug); err != nil {
		st.undoDisplacedSave(target, prevMD, prevErr == nil, hadCopy)
		return st.displacedSaveError(owner, md, err)
	}
	// saveSessionData returns nil for a pull that stopped early and for a
	// missing config dir: only a match time this save stamped proves the
	// copy holds what the container had.
	saved, err := LoadSessionMetadata(mdPath)
	if err != nil {
		st.undoDisplacedSave(target, prevMD, prevErr == nil, hadCopy)
		return st.displacedSaveError(owner, md, err)
	}
	if matched, err := time.Parse(time.RFC3339, saved.MemoryMatchedAt); err != nil || matched.Before(before) {
		st.undoDisplacedSave(target, prevMD, prevErr == nil, hadCopy)
		return st.displacedSaveError(owner, md, fmt.Errorf("the saved copy does not carry the container's memory"))
	}
	st.opts.Logger(fmt.Sprintf("Saved the memory of session %s to session %s: resume it with %s", owner, target, ResumeCommand(target, profileName, profileFromDefault, false)))
	return nil
}

// undoDisplacedSave takes back a displaced save that did not finish: it
// removes the partial copy and the metadata stamp the failed save wrote, so
// the next resume weighs the container's memory against the same threshold
// as the refused one - the epoch for an owner that had no saved copy - and
// saves it again instead of trusting the partial copy and clearing the only
// full one. An owner that already had a saved copy keeps what the failed
// save left: its own match time carried across, so its retry already weighs
// against the last real match.
func (st *setupState) undoDisplacedSave(target string, prevMD *SessionMetadata, hadPrevMD, hadCopy bool) {
	if hadCopy {
		return
	}
	if err := os.RemoveAll(filepath.Join(st.opts.SessionsDir, target, st.opts.Tool.ConfigDirName())); err != nil {
		st.opts.Logger(fmt.Sprintf("Warning: Could not remove the partial save of session %s: %v", target, err))
	}
	mdPath := filepath.Join(st.opts.SessionsDir, target, "metadata.json")
	if hadPrevMD {
		if err := saveMetadata(mdPath, *prevMD); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Could not restore the metadata of session %s: %v", target, err))
		}
		return
	}
	if err := os.Remove(mdPath); err != nil && !os.IsNotExist(err) {
		st.opts.Logger(fmt.Sprintf("Warning: Could not remove the metadata of session %s: %v", target, err))
	}
}

// displacedSaveError is the launch error when the memory session owner left
// in this container cannot be saved before a fresh resume clears it: the
// container and its memory are left exactly as they are.
func (st *setupState) displacedSaveError(owner string, md *SessionMetadata, err error) error {
	slotCmd := st.resumeCommand(st.opts.ResumeFromID) + " --slot <n>"
	remedy := fmt.Sprintf("retry, or resume session %s with a free slot ('%s') to leave this container untouched", st.opts.ResumeFromID, slotCmd)
	if md != nil && md.ContainerName == st.result.ContainerName {
		remedy = fmt.Sprintf("retry, resume session %s to keep its memory in place ('%s'), or resume session %s with a free slot ('%s') to leave this container untouched",
			owner, st.resumeCommand(owner), st.opts.ResumeFromID, slotCmd)
	}
	return fmt.Errorf("failed to save the memory of session %s in container %s before clearing it, leaving it in place (%s): %w",
		owner, st.result.ContainerName, remedy, err)
}

// resumeCommand renders the command that resumes sessionID, repeating the
// profile its metadata recorded: the profile can select the tool, and with
// it the sessions directory the resume reads, so a printed command that
// dropped it would not find the session.
func (st *setupState) resumeCommand(sessionID string) string {
	if md, err := LoadSessionMetadata(filepath.Join(st.opts.SessionsDir, sessionID, "metadata.json")); err == nil {
		return ResumeCommand(sessionID, md.ProfileName, md.ProfileFromDefault, false)
	}
	return "coi shell --resume=" + sessionID
}

// phaseSessionMark records a new session as the owner of the tool memory in
// the container this launch created: the fresh container holds no memory
// yet, so everything the session writes there from now on is its own, and a
// fresh resume after a crash must find the mark naming the session (see
// sessionMarkFile). Launches that reuse the container move the mark where
// they clear or restore memory instead (clearToolMemory, phaseResumeRestore);
// one that touches no memory must not move it, or the owner of the memory
// that stays would lose the mark. An explicit --container attach uses the
// container as it is and marks nothing; an ephemeral container dies with its
// session and is never resumed into.
func (st *setupState) phaseSessionMark(_ context.Context) (Teardown, error) {
	if !st.opts.Persistent || st.opts.SessionID == "" || st.skipLaunch || st.opts.ResumeFromID != "" || st.opts.Tool == nil {
		return nil, nil
	}
	if _, ok := st.opts.Tool.(tool.ToolWithMemoryPaths); !ok {
		return nil, nil
	}
	if err := markSessionInContainer(st.result.Manager, st.result.HomeDir, st.opts.SessionID, sessionMarkFile(st.opts.Tool)); err != nil {
		st.opts.Logger(fmt.Sprintf("Warning: Could not record the session in the container: %v", err))
	}
	return nil, nil
}

// 10 / 10.2 / 10.5 Note reused mounts, auto-trust workspace mise config, and
// set the auto-context path for config-based tools (before setupCLIConfig).
func (st *setupState) phaseMountsAndContextPath(_ context.Context) (Teardown, error) {
	// Workspace and configured mounts are already mounted (added before container start in phaseCreateContainer)
	if st.skipLaunch {
		st.opts.Logger("Reusing existing workspace and mount configurations")
	}

	// Auto-trust mise config files in the workspace so mise doesn't
	// prompt or error when the workspace contains mise.toml / .tool-versions.
	// Deferred into the context-files exec (phaseInjectContext), like the
	// timezone, instead of a round trip of its own.
	st.pendingGuestOps = append(st.pendingGuestOps, miseTrustOp(st.result.ContainerWorkspacePath))

	// Set auto-context path for config-based tools (must happen before setupCLIConfig
	// so the path is included in GetSandboxSettings output)
	if st.opts.Tool != nil && config.BoolVal(st.opts.Context.Auto) {
		if acp, ok := st.opts.Tool.(tool.ToolWithAutoContextPath); ok {
			acp.SetAutoContextPath(filepath.Join(st.result.HomeDir, "SANDBOX_CONTEXT.md"))
		}
	}
	return nil, nil
}

// seedToolConfig copies the tool's config in and records the copied files for
// the grants report.
func (st *setupState) seedToolConfig(tcf tool.ToolWithConfigDirFiles) {
	copied, err := setupCLIConfig(st.result.Manager, st.opts.CLIConfigPath, st.result.HomeDir, tcf, st.opts.Logger)
	if err != nil {
		st.opts.Logger(fmt.Sprintf("Warning: Failed to setup %s config: %v", st.opts.Tool.Name(), err))
	}
	st.toolFiles = copied
}

// freshMemory reports whether this launch reuses a persistent container with
// [tool] memory = "fresh", so the tool's earlier memory must not carry over:
// a restarted container, or a running one (left by a plain exit, reached by
// --resume) with no tool session live in it. A live session is attached to,
// not reset. An explicit --container attach uses the container as it is.
func (st *setupState) freshMemory() bool {
	if !st.freshMemoryChecked {
		st.freshMemoryChecked = true
		st.freshMemoryReuse = st.opts.FreshToolMemory && st.opts.Persistent && st.opts.Tool != nil &&
			st.skipLaunch && st.opts.ContainerName == "" &&
			(st.restarted || !toolSessionLive(st.result.Manager, st.result.ContainerName, st.result.HomeDir, st.opts.Tool))
	}
	return st.freshMemoryReuse
}

// 11. Setup CLI tool config (skip if resuming — config already restored).
func (st *setupState) phaseSetupCLIConfig(_ context.Context) (Teardown, error) {
	if st.freshMemory() && st.opts.ResumeFromID == "" {
		markName := ""
		if st.opts.Tool != nil {
			markName = sessionMarkFile(st.opts.Tool)
		}
		cleared, err := clearToolMemory(st.result.Manager, st.result.HomeDir, st.opts.Tool, markName, st.opts.SessionID, st.opts.Logger)
		if err != nil {
			return nil, err
		}
		st.result.memoryCleared = cleared
	}
	if st.opts.Tool != nil {
		if tcf, ok := st.opts.Tool.(tool.ToolWithConfigDirFiles); ok {
			if st.opts.CLIConfigPath != "" && st.opts.ResumeFromID == "" {
				_, statErr := os.Stat(st.opts.CLIConfigPath)
				hostDirExists := statErr == nil

				if hostDirExists || tcf.AlwaysSetupConfig() {
					switch {
					case !st.skipLaunch:
						st.opts.Logger(fmt.Sprintf("Setting up %s config...", st.opts.Tool.Name()))
						st.seedToolConfig(tcf)
					case !toolConfigSeeded(st.result.Manager, st.result.HomeDir, tcf):
						// Persistent reuse with a tool coi hasn't seeded in this
						// container yet — e.g. a profile that shares [container]
						// session_name but sets a different [tool] name, so you
						// re-enter the same container (code, packages, state) with
						// another tool (#708 follow-up). Keyed on the tool's own
						// essential config files (not dir existence/content, which
						// the base image and agent installers pre-populate). Seed
						// its config once so it authenticates, without touching the
						// original tool's config or conversation history.
						st.opts.Logger(fmt.Sprintf("Setting up %s config in reused container (first use of this tool here)...", st.opts.Tool.Name()))
						st.seedToolConfig(tcf)
					default:
						st.opts.Logger(fmt.Sprintf("Reusing existing %s config (persistent container)", st.opts.Tool.Name()))
					}
				} else if statErr != nil && !os.IsNotExist(statErr) {
					return nil, fmt.Errorf("failed to check %s config directory: %w", st.opts.Tool.Name(), statErr)
				}
			} else if st.opts.ResumeFromID != "" {
				st.opts.Logger(fmt.Sprintf("Resuming session - using restored %s config", st.opts.Tool.Name()))
			}
		} else if st.opts.Tool.ConfigDirName() == "" {
			st.opts.Logger(fmt.Sprintf("Tool %s uses ENV-based auth, skipping config setup", st.opts.Tool.Name()))
		}
	}
	return nil, nil
}

// 11.05 Copy [tool] skills into the tool's skills dir. Runs on every launch,
// reuse and resume included, so the container holds the host's current skills.
func (st *setupState) phaseInstallSkills(_ context.Context) (Teardown, error) {
	installSkills(st.result.Manager, st.result.HomeDir, st.opts.Tool, st.opts.Skills, st.opts.Logger)
	return nil, nil
}

// 11.1 Persist the tool's resolved env as container-level environment.* so
// every exec inherits the profile's tool config (#744).
func (st *setupState) phaseApplyToolEnv(ctx context.Context) (Teardown, error) {
	if st.opts.Tool != nil {
		applyToolContainerEnv(ctx, st.result.ContainerName, st.result.ContainerWorkspacePath, st.opts.Tool, st.opts.Logger)
	}
	// The last instance-config write of setup: read the applied config now,
	// in the background, overlapping the file copies that follow.
	st.startAppliedRead()
	return nil, nil
}

// 11.5 Setup configured [[credentials]] entries (fresh, non-resume launches).
func (st *setupState) phaseSetupCredentials(_ context.Context) (Teardown, error) {
	if !st.skipLaunch && st.opts.ResumeFromID == "" && st.opts.CredentialConfig != nil && len(st.opts.CredentialConfig.Entries) > 0 {
		st.opts.Logger("Setting up configured credentials...")
		copied, err := setupCredentials(st.result.Manager, st.result.HomeDir, st.opts.CredentialConfig.Entries, st.opts.Logger)
		if err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Failed to setup credentials: %v", err))
		}
		st.copiedCredentials = copied
	}
	return nil, nil
}

// 12 / 13 Inject the sandbox context file (~/SANDBOX_CONTEXT.md) and, for tools
// that support it, the native auto-context file (e.g. Claude's ~/.claude/CLAUDE.md).
// The canary files are planted in the same exec.
func (st *setupState) phaseInjectContext(ctx context.Context) (Teardown, error) {
	// Runs for both new and resumed sessions so dynamic info stays current.
	// The context files state whether Docker works, from the applied config.
	st.awaitApplied()
	// The leftover-file check and the copy record ride along first, so a
	// later failing op can't cut them short. The check skips this launch's
	// copies, and runs before they are recorded.
	var ops []guestOp
	if op, ok := st.planLeftoverCheck(); ok {
		ops = append(ops, op)
	}
	if !st.skipLaunch {
		// A container setup just created: the manifest covers every copy.
		ops = append(ops, markManifestCompleteOp())
	}
	if op, ok := recordCopiesOp(st.copiesThisLaunch()); ok {
		ops = append(ops, op)
	}
	if op, ok := sealedCredentialsOp(st.opts.Tool, st.result.HomeDir, st.toolFiles); ok {
		ops = append(ops, op)
	}
	ops = append(ops, st.pendingGuestOps...)
	canaries, err := PlanCanaries(ctx, st.result.ContainerName, st.result.HomeDir, st.opts.Canaries, !st.skipLaunch, !st.containerStarted)
	if err != nil {
		st.opts.Logger(fmt.Sprintf("Warning: %v", err))
	}
	out, ctxInfo := injectSandboxContextFiles(st.result, st.opts, ops, canaries.ops())
	st.leftovers.parse(out)
	st.contextInfo = ctxInfo
	st.pendingGuestOps = nil
	reportTimezone(out, st.opts.Timezone, st.opts.Logger)
	reportMiseTrust(out, st.opts.Logger)
	reportSudoRestore(out, st.opts.Logger)
	reportSealedCredentials(out, st.opts.Tool, st.opts.Logger)
	if err := canaries.finish(ctx, out, st.sessionDebug); err != nil {
		st.opts.Logger(fmt.Sprintf("Warning: %v", err))
	}
	return nil, nil
}

// restoredToolFiles lists the tool's essential config files (its login file
// among them) that restoreSessionData put back from the saved session, which
// the report lists so a restored login isn't left out.
func restoredToolFiles(sessionsDir, resumeID, homeDir string, t tool.Tool) []CredentialEntry {
	tcf, ok := t.(tool.ToolWithConfigDirFiles)
	if !ok {
		return nil
	}
	saved := filepath.Join(sessionsDir, resumeID, tcf.ConfigDirName())
	essential, _ := toolHostFiles(saved, homeDir, tcf)
	var out []CredentialEntry
	for _, f := range essential {
		if _, err := os.Stat(f.HostPath); err == nil {
			out = append(out, f)
		}
	}
	return out
}
