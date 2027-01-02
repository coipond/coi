package session

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/tool"
)

// 4. Check if the container already exists and decide whether to reuse,
// restart, or delete-and-recreate it; sets skipLaunch accordingly.
func (st *setupState) phaseReconcileExisting(ctx context.Context) (Teardown, error) {
	exists, err := st.result.Manager.Exists()
	if err != nil {
		return nil, fmt.Errorf("failed to check if container exists: %w", err)
	}

	// An explicitly named container (--container) is attached to, never
	// created — so it must already exist. Without this guard a missing name
	// silently skips both the reuse branch (exists is false) and the
	// creation branch (skipLaunch is true), then fails with a misleading
	// "container not ready" only after the full ready_timeout wait.
	if st.opts.ContainerName != "" {
		if !exists {
			return nil, container.SentinelError(container.ErrContainerNotFound,
				fmt.Sprintf("container '%s' not found - omit --container to launch a new container for this workspace", st.opts.ContainerName))
		}
		st.skipLaunch = true
		st.opts.Logger("Using existing container, skipping creation...")
	}

	if exists {
		// Check if container is currently running
		running, err := st.result.Manager.Running()
		if err != nil {
			return nil, fmt.Errorf("failed to check if container is running: %w", err)
		}

		if running {
			// Container is running - this is an active session!
			if st.opts.Persistent || st.opts.ContainerName != "" || st.opts.ResumeFromID != "" {
				// Reuse running container if: persistent mode, --container flag, or explicit resume.
				// The resume case covers post-reboot Incus stateful restore: a non-persistent
				// container may be Running because Incus restored it; --resume should reuse it.
				// A RUNNING container cannot be remounted safely, so refuse
				// to attach when it still has a DIFFERENT workspace mounted —
				// the normal hazard for a named session (session_name) whose
				// previous checkout's session is still live. Attaching would
				// silently hand this launch the other checkout's files.
				// An EXPLICIT --container is exempt: naming the container is
				// the user saying "attach to that container as it is",
				// wherever it was created from (the documented testing flow).
				if st.opts.ContainerName == "" {
					if src := st.result.Manager.GetWorkspaceSource(); src == "" {
						st.opts.Logger("Warning: could not determine the running container's workspace source; skipping the workspace-match check")
					} else if !config.SameDir(src, st.opts.WorkspacePath) {
						return nil, fmt.Errorf(
							"container %s is running with a different workspace mounted (%s); "+
								"stop that session first (coi container stop %s) or launch from that workspace",
							st.result.ContainerName, src, st.result.ContainerName)
					}
				}
				// Incus can start a persistent container itself (autostart
				// after a host restart), mounting a moved source unchecked.
				if err := RefuseMovedMountSources(st.result.ContainerName,
					runningMountSourcesRemedy(st.result.ContainerName, st.opts.ContainerName != "")); err != nil {
					return nil, err
				}
				// Also for an explicit --container: without sudo, Docker on
				// a running container would still hand out root.
				if err := refuseDockerWithoutSudo(st.result.ContainerName, hardeningPolicyFrom(&st.opts),
					dockerSudoRemedy(st.result.ContainerName, st.opts.ContainerName != "")); err != nil {
					return nil, err
				}
				// Also for an explicit --container: the egress rules rely on
				// the keys, and coi does not change a running container's NIC
				// (applying port_isolation re-plugs eth0 mid-session).
				if err := RefuseMissingNICSecurity(st.result.ContainerName, networkMode(st.opts.Network.Config),
					nicSecurityRemedy(st.result.ContainerName, st.opts.ContainerName != "")); err != nil {
					return nil, err
				}
				if err := RefuseNICEgressLimitMismatch(st.result.ContainerName, EgressRate(st.opts.LimitsConfig),
					egressRemedy(st.result.ContainerName, st.opts.ContainerName != "")); err != nil {
					return nil, err
				}
				st.opts.Logger("Container already running, reusing...")
				if st.opts.Persistent && st.opts.ContainerName == "" {
					WarnOutdatedImage(st.result.ContainerName, st.opts.Logger)
				}
				// A RUNNING container's kernel-surface settings cannot be
				// changed (nesting is rejected, the deny list is racy), so
				// only surface a config mismatch instead of applying it. Skip
				// for an explicit --container attach: that means "use it as it
				// is", and its config may legitimately come from an Incus
				// profile we neither manage nor should second-guess.
				if st.opts.ContainerName == "" {
					warnHardeningMismatch(st.result.ContainerName, hardeningPolicyFrom(&st.opts), st.opts.Logger)
					warnLimitsDrift(st.result.ContainerName, st.opts.IncusProject, st.opts.LimitsConfig, st.opts.Logger)
				}
				// Strip the previous session's port devices NOW, before the
				// port preflight below bind-probes: their live forkproxy
				// listeners would otherwise make the session collide with its
				// own ports (pinned entries hard-fail, pool numbers drift).
				RemoveStalePortDevices(st.result.Manager, st.opts.Logger)
				// Deliberately do NOT reconcile protect-* devices here. This
				// branch reuses an already-RUNNING container, so (a) there is no
				// Start(), hence no "Missing source path" start-validation to
				// prevent — the #610 wedge only bites the stopped branch below —
				// and (b) hot-removing a protect-* device from a live container
				// would DROP a read-only protection mid-session: a source that
				// went missing while still mounted keeps writes blocked, but
				// RemoveDevice would reopen it to a possibly-malicious agent.
				// Reconciliation happens on the next stopped->start cycle.
				st.skipLaunch = true
			} else {
				// A running container exists for this slot but we're not resuming or in
				// persistent mode — AllocateSlot() should have avoided this slot.
				return nil, fmt.Errorf("slot %d is already in use by a running container %s - this should not happen (bug in slot allocation)", st.opts.Slot, st.result.ContainerName)
			}
		} else {
			// Container exists but is stopped (or frozen)
			if err := RefuseFrozenWithMasks(st.result.ContainerName); err != nil {
				return nil, err
			}
			if st.opts.Persistent || st.opts.ContainerName != "" {
				// Restart the stopped container
				// This includes: persistent containers OR containers specified via --container flag
				// An explicit --container skips the kernel-surface reconcile,
				// so without sudo its Docker settings are checked here.
				if st.opts.ContainerName != "" {
					if err := refuseDockerWithoutSudo(st.result.ContainerName, hardeningPolicyFrom(&st.opts),
						stoppedDockerSudoRemedy(st.result.ContainerName)); err != nil {
						return nil, err
					}
					if err := RefuseMissingNICSecurity(st.result.ContainerName, networkMode(st.opts.Network.Config),
						nicSecurityRemedy(st.result.ContainerName, true)); err != nil {
						return nil, err
					}
					// coi does not reconcile an explicit --container: its cap
					// must already be the configured one.
					if err := RefuseNICEgressLimitMismatch(st.result.ContainerName, EgressRate(st.opts.LimitsConfig),
						egressRemedy(st.result.ContainerName, true)); err != nil {
						return nil, err
					}
				}
				if st.opts.ContainerName == "" {
					WarnOutdatedImage(st.result.ContainerName, st.opts.Logger)
				}
				teardown := st.launchTeardown(ctx, false)
				if err := restartStoppedContainer(ctx, st.result, &st.opts, st.result.ContainerName); err != nil {
					return teardown, err
				}
				st.skipLaunch = true
				st.restarted = st.opts.ContainerName == ""
				st.containerStarted = true
				return teardown, nil
			} else {
				// A protected container is never deleted as a leftover, even
				// with an explicit persistent = false in config: protection
				// outlives config edits until `coi container unprotect`.
				if container.DeleteProtected(context.Background(), st.result.ContainerName) {
					return nil, errors.New(container.DeleteProtectedRefusal(st.result.ContainerName))
				}
				// A concurrent `coi image publish` may be reading this
				// stopped container into an image; deleting it mid-publish
				// loses both. Take the publish lock before the save and
				// hold it across the delete: busy means a publish, a
				// session Cleanup mid-delete, a `coi clean` or an address
				// sweep (which take this lock too) is working on this
				// container, so refuse rather than race it.
				// TryLockForDelete is not used here: the launch already
				// holds the launch lock, and its own try-lock would read
				// that as busy.
				publishRelease, err := TryLockForPublish(st.result.ContainerName)
				if err != nil {
					if errors.Is(err, flock.ErrBusy) {
						return nil, fmt.Errorf("another coi is publishing or deleting %s; try again when it finishes", st.result.ContainerName)
					}
					return nil, fmt.Errorf("could not take the publish lock for %s: %w", st.result.ContainerName, err)
				}
				defer publishRelease()
				if err := st.saveStoppedLeftover(); err != nil {
					return nil, err
				}
				// Delete the stopped leftover container
				st.opts.Logger("Found stopped leftover container from previous session, deleting...")
				if err := st.result.Manager.Delete(true); err != nil {
					return nil, fmt.Errorf("failed to delete leftover container: %w", err)
				}
				// Brief pause to let Incus fully delete
				time.Sleep(500 * time.Millisecond)
			}
		}
	}
	return nil, nil
}

// 4.6 Defense-in-depth: gate untrusted out-of-workspace mounts, forwarded
// sockets, credential entries, and port publications at the single
// chokepoint every caller passes through. Runs on reuse paths too.
func (st *setupState) phaseFilterTrusted(_ context.Context) (Teardown, error) {
	gated := GateTrusted(TrustedForwarding{
		Mounts:      st.opts.MountConfig,
		Sockets:     st.opts.Network.Sockets,
		Credentials: st.opts.CredentialConfig,
		Ports:       st.opts.Network.Ports,
	}, st.opts.WorkspacePath, st.result.ContainerName, st.opts.UntrustedRefusals, st.opts.UnapprovedDomains, st.skipLaunch, st.opts.Logger)
	st.opts.MountConfig = gated.Mounts
	st.opts.Network.Sockets = gated.Sockets
	st.opts.CredentialConfig = gated.Credentials
	st.opts.Network.Ports = gated.Ports

	// The approvals may have changed since the launch's early check: an image
	// build can wait minutes for a `coi trust` in another terminal. Check what
	// the gate keeps, before the container is created.
	if !st.opts.Security.Config.IsAllowCoiDirMountsEnabled() {
		if err := CheckKeptMountSources(st.opts.MountConfig); err != nil {
			return nil, err
		}
	}

	// On reuse, [[mounts]] devices persist from creation and are never re-added
	// (like mount-trust above), so a changed per-mount `shift` would otherwise
	// be a silent no-op. Warn when an attached mount device's shift no longer
	// matches the current config (#604).
	if st.skipLaunch && st.opts.MountConfig != nil {
		WarnMountShiftDrift(st.result.ContainerName, st.opts.MountConfig.Mounts, st.opts.Logger)
	}
	return nil, nil
}

// 4.7 Preflight the port plan BEFORE any container is created (fresh path) and
// AFTER stale port devices were stripped (reuse path).
func (st *setupState) phasePreflightPorts(_ context.Context) (Teardown, error) {
	resolvedPorts, err := ResolvePorts(st.opts.Network.Ports, st.opts.WorkspacePath, st.opts.SessionName, st.opts.Slot)
	if err != nil {
		return nil, fmt.Errorf("port preflight failed: %w", err)
	}
	st.resolvedPorts = resolvedPorts
	return nil, nil
}

// saveStoppedLeftover saves the session data of a stopped leftover into the
// session that owns it before the container is deleted: after a host reboot,
// a killed coi or a kept failed save the container holds the only copy of
// that session's last turns. Container names have no tool part, so the owner
// is the session whose metadata names the container with the newest
// saved_at, across every tool's sessions dir, and only if it saved after
// Incus created the container: a session whose setup failed writes no
// metadata, and a session resumed on another slot names that slot, so an
// older session on the slot never owns a later container. When the owner is
// the resumed session, a failed save or an unreadable creation time keeps
// the container and fails the launch; for any other owner the launch goes on
// and the failure is logged.
func (st *setupState) saveStoppedLeftover() error {
	if st.opts.SessionsDir == "" || st.opts.Tool == nil {
		return nil
	}
	baseDir := filepath.Dir(st.opts.SessionsDir)
	owner := newestSessionForContainer(baseDir, allSessionsTools(st.opts.Tool), st.result.ContainerName)
	if owner.id == "" || owner.tool.ConfigDirName() == "" {
		return nil
	}
	sessionsDir := GetSessionsDir(baseDir, owner.tool)
	resumed := sessionsDir == st.opts.SessionsDir && owner.id == st.opts.ResumeFromID
	created, err := leftoverCreatedAt(st.result.Manager)
	if err != nil {
		if resumed {
			return st.leftoverSaveError(fmt.Errorf("failed to read when it was created: %w", err))
		}
		st.logLeftover(fmt.Sprintf("Could not read when stopped container %s was created (%v), so session %s may not own it: deleting it unsaved",
			st.result.ContainerName, err, owner.id))
		return nil
	}
	if !savedAfterCreation(owner.savedAt, created) {
		st.logLeftover(fmt.Sprintf("Stopped container %s was created after session %s last saved, so no saved session owns it: deleting it unsaved",
			st.result.ContainerName, owner.id))
		return nil
	}
	if resumed {
		st.opts.Logger("Found stopped leftover container of the resumed session, saving its session data first...")
	} else {
		st.opts.Logger(fmt.Sprintf("Found stopped leftover container of session %s, saving its session data first...", owner.id))
	}
	err = saveSessionData(st.result.Manager, st.result.ContainerName, owner.id, owner.md.Persistent, owner.md.ProfileName, owner.md.ProfileFromDefault, owner.md.Workspace, sessionsDir, owner.tool, st.opts.Logger, st.sessionDebug)
	if err == nil {
		return nil
	}
	if resumed {
		return st.leftoverSaveError(err)
	}
	msg := fmt.Sprintf("Warning: failed to save session data of session %s from stopped container %s before deleting it (%v): the conversation since its last saved copy is lost",
		owner.id, st.result.ContainerName, err)
	st.logLeftover(msg)
	return nil
}

// leftoverSaveError is the launch error when the resumed session's stopped
// leftover cannot be saved: the container is kept.
func (st *setupState) leftoverSaveError(err error) error {
	return fmt.Errorf("failed to save session data from stopped container %s, leaving it in place (retry, or delete it with 'coi kill %s' to resume from the older saved copy): %w",
		st.result.ContainerName, st.result.ContainerName, err)
}

// creationTimeReader reads when Incus created a container.
type creationTimeReader interface {
	CreatedAt() (time.Time, error)
}

// leftoverCreatedAt returns when Incus created the container of mgr.
func leftoverCreatedAt(mgr container.ContainerManager) (time.Time, error) {
	c, ok := mgr.(creationTimeReader)
	if !ok {
		return time.Time{}, fmt.Errorf("creation time not available")
	}
	return c.CreatedAt()
}

// savedAfterCreation reports whether a session's saved_at is at or after the
// container's creation time, so that session's saved copy is the newest the
// container holds. A saved_at with no fraction may come from an older coi
// that wrote whole seconds, so the save can be up to a second later than it
// says: truncate the creation time to the second in that case.
func savedAfterCreation(savedAt, created time.Time) bool {
	if savedAt.Equal(savedAt.Truncate(time.Second)) {
		created = created.Truncate(time.Second)
	}
	return !savedAt.Before(created)
}

// logLeftover writes msg to the output and to the session log.
func (st *setupState) logLeftover(msg string) {
	st.opts.Logger(msg)
	st.sessionDebug(msg)
}

// containerOwner is a saved session that names a container: the tool that
// saved it, the session id, its metadata and its parsed saved_at.
type containerOwner struct {
	tool    tool.Tool
	id      string
	md      *SessionMetadata
	savedAt time.Time
}

// newestSessionsByContainer scans the sessions dirs of tools under baseDir
// once and maps every container name a session's metadata names to the
// session with the newest saved_at for it. A session with unreadable metadata
// or saved_at is skipped, and one naming no container is not a candidate.
// One scan serves any number of lookups, so a caller checking many containers
// pays for the sessions once, not once per container.
func newestSessionsByContainer(baseDir string, tools []tool.Tool) map[string]containerOwner {
	newest := make(map[string]containerOwner)
	for _, t := range tools {
		dir := GetSessionsDir(baseDir, t)
		sessions, err := ListSavedSessions(dir)
		if err != nil {
			continue
		}
		for _, sessionID := range sessions {
			metadata, err := LoadSessionMetadata(filepath.Join(dir, sessionID, "metadata.json"))
			if err != nil || metadata.ContainerName == "" {
				continue
			}
			savedTime, err := time.Parse(time.RFC3339, metadata.SavedAt)
			if err != nil {
				continue
			}
			cur, ok := newest[metadata.ContainerName]
			if !ok || savedTime.After(cur.savedAt) {
				newest[metadata.ContainerName] = containerOwner{tool: t, id: sessionID, md: metadata, savedAt: savedTime}
			}
		}
	}
	return newest
}

// newestSessionForContainer returns the saved session in the sessions dirs
// of tools under baseDir whose metadata names containerName with the newest
// saved_at, or the zero containerOwner when none does.
func newestSessionForContainer(baseDir string, tools []tool.Tool, containerName string) containerOwner {
	return newestSessionsByContainer(baseDir, tools)[containerName]
}

// sessionDebug writes msg to the session log only, as sessionDebug does for
// cleanup's save.
func (st *setupState) sessionDebug(msg string) {
	if st.result.Logger != nil {
		st.result.Logger.Println("[setup] " + msg)
	}
}
