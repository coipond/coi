package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/limits"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/nftmonitor"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/timing"
	"github.com/coipond/coi/internal/tool"
	"github.com/coipond/coi/internal/vmhost"
)

// runState is the mutable state accumulated across run pipeline phases.
// Each phase reads its inputs from state and writes its outputs back.
type runState struct {
	// After resolve-workspace
	absWorkspace string
	// nestedGitScan is the nested git walk started before the launch,
	// consumed by applySecurityMounts.
	nestedGitScan session.NestedGitScan

	// releaseLaunchLock releases the per-workspace launch lock taken at slot
	// selection (session.AcquireLaunchLock); called once the container is up.
	releaseLaunchLock func()

	// Run-script mode (coi run with no command): execute <workspace>/coi-run
	// from the workspace mount. The file is required to be executable, so it
	// runs directly and its shebang decides the interpreter.
	runScript bool

	// Prompt mode (coi run --prompt / --prompt-file / --prompt-name): run the
	// AI agent headlessly with a predefined prompt and exit with its status
	// code (#701). promptText is the resolved prompt; promptSessionID is a fresh
	// session id used to stage the prompt file and as the tool's --session-id.
	promptMode      bool
	promptText      string
	promptSessionID string
	promptTool      tool.Tool // resolved once in resolvePromptMode, reused by runPromptPhase

	// After validate-env
	containerName  string
	img            string
	effectiveAlias string

	// After launch-container (mount/socket config is parsed + trust-gated and
	// all disk devices are attached by the launch phase's pre-start hook; only
	// the wasRestarted reuse path resolves containerWorkspace later, in
	// configure-container)
	mgr                container.ContainerManager
	securityAppliedAt  time.Time // when the pre-start hook had attached the security mounts
	wasRestarted       bool
	useShift           bool                       // resolved by the launch phase's UID-mapping pre-start hook
	rawIdmapActive     bool                       // true when the container uses raw.idmap (mutually exclusive with per-device shift, #604)
	containerWorkspace string                     // in-container workspace path
	gitWorktree        *session.GitWorktreeLayout // external git dirs for a worktree checkout (#533), nil otherwise
	mountConfig        *session.MountConfig       // trust-gated
	socketConfig       *session.SocketConfig      // trust-gated
	credentialConfig   *session.CredentialConfig  // trust-gated [[credentials]] to seed (#726 follow-up)
	copiedCredentials  []session.CredentialEntry  // [[credentials]] copied, recorded in the copy manifest by the timezone exec
	portConfig         *session.PortConfig        // trust-gated [[ports]] to publish (#558)
	slot               int                        // resolved slot number (for port allocation)
	resolvedPorts      []session.PublishedPort    // preflighted port plan (see session.ResolvePorts)

	// After apply-network
	socketEnv map[string]string
	tz        string
	// networkApplied is set once apply-network replaced the boot isolation,
	// so the launch teardown has nothing left to lift.
	networkApplied bool

	// After start-monitoring
	monitorDaemon monitor.MonitorDaemon
	nftDaemon     nftmonitor.NFTMonitorDaemon
}

// chooseRunSlot picks the run's slot: --slot, or an auto-allocated one. A
// chosen container marked persistent makes the run persistent when config
// does not set [container] persistent (see inheritPersistedContainer).
func (a *App) chooseRunSlot(workspace string) (int, error) {
	if a.slot != 0 {
		if err := a.inheritPersistedContainer(session.ContainerName(workspace, a.sessionName(), a.slot)); err != nil {
			return 0, err
		}
		return a.slot, nil
	}
	return a.autoAllocateSlot(workspace, "Reusing persistent container on slot %d\n")
}

// endRunContainer deletes the run's container, or stops it when the run is
// persistent or `coi persist` marked it since launch. A mark that cannot be
// read stops the container instead of deleting it: deleting could destroy a
// kept one, and leaving it up would leave it without the run's firewall
// rules (the network teardown runs first). Only a container positively
// stopped is skipped — Frozen, Error or Stopping still hold processes, and
// a frozen one would resume without those rules on a later unfreeze — and
// the stop is forced: a plain stop unfreezes a frozen container first. The
// stop keeps only a container `coi persist` marked — it cleared the
// ephemeral property; Incus deletes one that was never persisted — and the
// warning says so. With liftIsolation it lifts the boot isolation once the
// container is gone or positively stopped — by this teardown or by an
// interrupted address-wait restart before it. A container still up, or
// whose state cannot be read, keeps its isolation.
func (a *App) endRunContainer(mgr container.ContainerManager, containerName string, liftIsolation bool) {
	down := false
	// handled marks that the mark branches below already stopped or deleted
	// the container; only a persistent one falls through to the stop below.
	handled := false
	if !a.persistent {
		persistent, err := container.IsPersistent(context.Background(), containerName)
		switch {
		case err != nil:
			handled = true
			if stopped, sErr := mgr.Stopped(); sErr == nil && stopped {
				fmt.Fprintf(os.Stderr, "Warning: %v; the container is stopped; it is kept only if 'coi persist' marked it\n", err)
				down = true
			} else if stopErr := mgr.Stop(true); stopErr != nil {
				fmt.Fprintf(os.Stderr, "Warning: %v; the container may still be running and could not be stopped (%v); stop it with 'coi container stop %s'\n", err, stopErr, containerName)
			} else {
				fmt.Fprintf(os.Stderr, "Warning: %v; the container was stopped; it is kept only if 'coi persist' marked it\n", err)
				down = true
			}
		case !persistent:
			handled = true
			fmt.Fprintf(os.Stderr, "Cleaning up container %s...\n", containerName)
			down = mgr.Delete(true) == nil
		}
	}
	if !handled {
		if running, _ := mgr.Running(); running {
			fmt.Fprintf(os.Stderr, "Stopping persistent container %s...\n", containerName)
			down = mgr.Stop(false) == nil
		}
	}
	if !liftIsolation {
		return
	}
	if !down {
		// Nothing to stop, or the stop or delete failed: the container may
		// have gone down before it. An interrupted wait restart stops it,
		// and Incus deletes a stopped ephemeral container.
		down, _ = mgr.Stopped()
	}
	if down {
		liftRunBootIsolation(containerName)
	}
}

// liftRunBootIsolation removes the boot block and the bridge isolation chain
// after endRunContainer deleted or stopped the container: they are host nft
// state keyed by name and outlive it. A container the teardown could not
// stop or delete keeps them — running without isolation is the worse
// failure. endRunContainer lifts only when apply-network never ran
// (runState.networkApplied): once apply-network succeeded, its own teardown
// owns the chains, and lifting here again would cost two nft deletes per
// clean run to remove nothing.
func liftRunBootIsolation(containerName string) {
	if err := network.RemoveBootIsolation(containerName); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to lift the boot isolation for %s: %v\n", containerName, err)
	}
}

// validateEnvRunPhase checks Incus availability, allocates a slot, resolves
// the image name, and validates the storage pool and alias.
func (a *App) validateEnvRunPhase(s *runState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "validate-env",
		RunFn: func(ctx context.Context) (_ session.Teardown, retErr error) {
			if err := validateSlotFlag(a.slot); err != nil {
				return nil, err
			}
			if err := checkIncus(); err != nil {
				return nil, err
			}
			if warning := container.CheckKernelVersion(); warning != "" {
				fmt.Fprintf(os.Stderr, "%s\n", warning)
			}

			// Refuse a [[mounts]] source that exposes coi's own directory here,
			// before the launch lock, the slot choice and the image build below:
			// a build can take minutes and would only end in this refusal. The
			// trust gate runs in launch-container; FilterTrusted keeps the same
			// set here, and all four kinds must be passed because the approval
			// fingerprint covers them together.
			if !a.cfg.Security.IsAllowCoiDirMountsEnabled() {
				mc, err := ParseMountConfig(a.cfg)
				if err != nil {
					return nil, fmt.Errorf("invalid mount configuration: %w", err)
				}
				sc, err := ParseSocketConfig(a.cfg)
				if err != nil {
					return nil, fmt.Errorf("invalid socket configuration: %w", err)
				}
				cc, err := ParseCredentialConfig(a.cfg)
				if err != nil {
					return nil, fmt.Errorf("invalid credential configuration: %w", err)
				}
				if err := session.CheckMountSources(session.TrustedForwarding{
					Mounts:      mc,
					Sockets:     sc,
					Credentials: cc,
					Ports:       ParsePortConfig(a.cfg),
				}, s.absWorkspace); err != nil {
					return nil, err
				}
			}

			// Serialise slot selection with concurrent launches of the same
			// workspace/session_name until our container is up (see
			// session.AcquireLaunchLock); released by launch-container, or
			// here / at teardown if anything fails first.
			release, err := session.AcquireLaunchLock(ctx, s.absWorkspace, a.sessionName(), stderrLogFn)
			if err != nil {
				return nil, err
			}
			s.releaseLaunchLock = release
			defer func() {
				if retErr != nil {
					release()
				}
			}()

			slotNum, err := a.chooseRunSlot(s.absWorkspace)
			if err != nil {
				return nil, err
			}
			s.containerName = session.ContainerName(s.absWorkspace, a.sessionName(), slotNum)
			s.slot = slotNum

			img := ResolveImageName(a.cfg)
			if err := AutoBuildIfNeeded(a.cfg, a.autoBuildProfile(), img); err != nil {
				return nil, err
			}
			if err := CheckAndReportStaleBase(a.cfg, a.autoBuildProfile(), img); err != nil {
				return nil, err
			}
			if err := container.ValidateStoragePool(a.cfg.Container.StoragePool); err != nil {
				return nil, err
			}
			s.img = img

			effectiveAlias, err := validateAndPrepareAlias(a.cfg.Container.Alias)
			if err != nil {
				return nil, err
			}
			s.effectiveAlias = effectiveAlias
			// Teardown releases the lock if the run never reached launch-container.
			return func() { release() }, nil
		},
	}
}

// launchContainerRunPhase launches or reuses the container and registers a
// teardown that stops or deletes it on exit.
func (a *App) launchContainerRunPhase(s *runState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "launch-container",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			network.EnsureBridgeInTrustedZone(stderrLogFn)
			fmt.Fprintf(os.Stderr, "Launching container %s from image %s...\n", s.containerName, s.img)

			mgr := container.NewManager(s.containerName)
			mgr.StartRetry = addressStartRetry(ctx)
			mgr.InitConfig = append(
				[]string{session.WorkspaceConfigKey + "=" + s.absWorkspace},
				container.ProtectionInitConfig(a.persistent, a.cfg.Container.IsDeleteProtectionEnabled())...)
			containerExists, err := mgr.Exists()
			if err != nil {
				return nil, fmt.Errorf("failed to check if container exists: %w", err)
			}
			s.wasRestarted = containerExists && a.persistent
			if s.wasRestarted {
				session.WarnOutdatedImage(s.containerName, stderrLogFn)
			}

			// Mount/socket config is parsed and trust-gated BEFORE launch so the
			// pre-start hook below can attach every disk device to the stopped
			// container (all host-side computation; no container required).
			mc, err := ParseMountConfig(a.cfg)
			if err != nil {
				return nil, fmt.Errorf("invalid mount configuration: %w", err)
			}
			sc, err := ParseSocketConfig(a.cfg)
			if err != nil {
				return nil, fmt.Errorf("invalid socket configuration: %w", err)
			}
			cc, err := ParseCredentialConfig(a.cfg)
			if err != nil {
				return nil, fmt.Errorf("invalid credential configuration: %w", err)
			}
			// One combined trust gate over mounts + sockets + credentials + ports,
			// so the per-source fingerprint matches what `coi trust` recorded.
			pc := ParsePortConfig(a.cfg)
			// The last config merge is done: add the approved allowed_domains of
			// project sources before applyNetworkIsolation reads the list.
			unapprovedDomains := a.gateNetworkDomains(a.cfg)
			gated := session.GateTrusted(session.TrustedForwarding{Mounts: mc, Sockets: sc, Credentials: cc, Ports: pc},
				s.absWorkspace, s.containerName, a.cfg.UntrustedRefusals(), unapprovedDomains, s.wasRestarted, stderrLogFn)
			s.mountConfig, s.socketConfig, s.credentialConfig, s.portConfig = gated.Mounts, gated.Sockets, gated.Credentials, gated.Ports
			// The approvals may have changed since validate-env: an image build
			// can wait minutes for a `coi trust` in another terminal. Check what
			// the gate keeps, before any container is created or restarted.
			if !a.cfg.Security.IsAllowCoiDirMountsEnabled() {
				if err := session.CheckKeptMountSources(gated.Mounts); err != nil {
					return nil, err
				}
			}
			// Tool data (opencode's session DB/snapshots) persists on the host
			// outside the workspace (#929). coi-generated, so added past the
			// trust gate.
			if t := a.runDataTool(s); t != nil {
				hostHome, err := os.UserHomeDir()
				if err != nil {
					return nil, fmt.Errorf("failed to get home directory: %w", err)
				}
				s.mountConfig = session.WithToolDataMounts(s.mountConfig, filepath.Join(hostHome, ".coi"), t, s.absWorkspace)
			}
			if kv := session.MountSourcesInitConfig(s.mountConfig); kv != "" {
				mgr.InitConfig = append(mgr.InitConfig, kv)
			}
			// Instance limits ride on init; a reused container reconciles
			// them in preRestart instead.
			limitsConfig := &a.cfg.Limits
			limitOpts := session.LimitsApplyOptions(s.containerName, a.cfg.Incus.Project, limitsConfig)
			if limitsConfig.HasAny() {
				pairs, err := limits.InitConfigPairs(limitOpts)
				if err != nil {
					return nil, fmt.Errorf("failed to apply resource limits: %w", err)
				}
				mgr.InitConfig = append(mgr.InitConfig, pairs...)
			}
			// Restricted/allowlist: the eth0 anti-spoofing keys and the IPv6
			// sysctls ride on init (shell parity). When Incus refuses them,
			// the container is created without them and preStart sets them.
			if session.NICSecurityRequired(a.cfg.Network.Mode) {
				mgr.PreBootArgs = container.PreBootInitArgs()
			}

			// Before anything of a frozen container changes;
			// launchOrReuseContainer checks again right before it acts.
			if s.wasRestarted {
				if err := session.RefuseFrozenWithMasks(s.containerName); err != nil {
					return nil, err
				}
			}

			// A reused persistent container still carries the previous
			// session's port devices; strip them while it is STOPPED so they
			// neither fail the start (a stale device whose old host port is
			// now taken aborts the whole container start) nor linger for
			// entries that were removed or untrusted since. The current plan
			// is re-published after start.
			// (Only when stopped: a RUNNING container belongs to a concurrent
			// session — launchOrReuseContainer refuses it below — and its live
			// port forwards must not be yanked here.)
			if s.wasRestarted {
				if running, _ := mgr.Running(); !running {
					logFn := stderrLogFn
					session.RemoveStalePortDevices(mgr, logFn)
				}
			}

			// Preflight the port plan BEFORE launching: pinned host ports
			// already in use abort here; auto/pool ports get their final
			// numbers (see session.ResolvePorts).
			s.resolvedPorts, err = session.ResolvePorts(s.portConfig, s.absWorkspace, a.sessionName(), s.slot)
			if err != nil {
				return nil, fmt.Errorf("port preflight failed: %w", err)
			}

			// Pre-start hook: runs AFTER init but BEFORE first start, on fresh
			// launches only (reused persistent containers go through preRestart
			// below, which re-decides the mapping and reconciles the security
			// devices). Two jobs:
			//  1. Apply the workspace UID mapping (raw.idmap on a host/code UID
			//     mismatch; Colima/Lima auto-detect) so it takes effect at first
			//     boot (#530).
			//  2. Attach ALL disk devices (workspace, additional mounts, security
			//     + secret masks) to the STOPPED container, exactly like the shell
			//     path does. The devices then materialize at start, so a
			//     filesystem that cannot satisfy security.idmap.isolated (e.g. a
			//     virtiofs workspace under OrbStack/Colima) fails the START — where
			//     the existing isolation fallback disables isolation and retries —
			//     instead of failing a post-start hot-mount with no fallback at
			//     all (issue #534).
			// If the ephemeral isolation fallback recreates the container, this
			// hook re-runs on the fresh container, re-applying mapping and devices.
			// s.useShift is set by whichever hook runs (preStart or preRestart)
			// before anything reads it.
			logFn := stderrLogFn
			hardening := a.hardeningPolicy()
			warnDockerHardeningConflict(a.cfg)
			preStart := func() error {
				defer timing.Start(timing.CatStep, "pre-start-hook")()
				// The kernel-surface policy is applied once at init by
				// LaunchWithPreStartPolicy (below), before this hook runs — no
				// second apply needed here.
				// Detect a git worktree checkout (.git is a file → external git dirs)
				// BEFORE the UID-mapping decision: the common dir is mounted as its
				// own shift-carrying disk device, so its filesystem votes on that
				// decision too (#683). A valid layout forces preserve-path so git's
				// pointers resolve, and its internals are mounted + protected in
				// applyWorkspaceMounts (#533).
				layout, wtErr := session.ResolveGitWorktree(s.absWorkspace)
				if wtErr != nil {
					logFn(fmt.Sprintf("Warning: git worktree not mounted (%v); git commands may fail in the container", wtErr))
				}
				s.gitWorktree = layout
				var idmapErr error
				s.useShift, s.rawIdmapActive, idmapErr = session.ConfigureUIDMapping(s.containerName, session.MountSources(s.absWorkspace, s.mountConfig, session.WorktreeSources(layout)...), a.cfg.Incus.DisableShift, logFn)
				if idmapErr != nil {
					// Fail fast (#838): abort the launch rather than boot an agent
					// against a workspace it cannot write.
					return idmapErr
				}
				// Root disk limits before first boot (shell parity); the
				// instance limits rode on init.
				if limitsConfig.HasAny() {
					if err := limits.ApplyDiskLimits(limitOpts); err != nil {
						return fmt.Errorf("failed to apply resource limits: %w", err)
					}
				}
				if err := applyRunPreBootNetwork(s.containerName, a.cfg.Network.Mode, mgr.PreBootApplied, logFn); err != nil {
					return err
				}
				// Cap the traffic leaving the session before first boot (shell
				// parity). Fatal in every network mode.
				if err := session.CapNewInstanceEgress(s.containerName, session.EgressRate(limitsConfig)); err != nil {
					return err
				}
				if layout != nil && session.WorkspaceUnderSystemDir(s.absWorkspace) {
					return fmt.Errorf("git worktree workspace %q is under a system directory; cannot preserve its host path to mount git internals safely", s.absWorkspace)
				}
				s.containerWorkspace = a.resolveContainerWorkspacePath(s.absWorkspace, layout != nil)
				defer timing.Start(timing.CatStep, "apply-workspace-mounts")()
				err := a.applyWorkspaceMounts(mgr, s.containerName, s.absWorkspace, &s.containerWorkspace, s.mountConfig, s.useShift, s.rawIdmapActive, false, layout, s.nestedGitScan)
				s.securityAppliedAt = time.Now()
				return err
			}

			// preRestart reconciles a REUSED persistent container's security devices
			// against the current workspace before it is restarted (issue #610). The
			// creation-time protect-*/mask-*/gitc-* devices keep their original host
			// sources; a source removed while the container was stopped would make
			// Incus reject the container at start-validation. Read the existing
			// workspace mount, re-resolve the worktree layout, strip those devices,
			// and re-run the SAME security setup fresh launch uses (applySecurityMounts).
			preRestart := func() error {
				if err := session.RefuseMovedMountSources(s.containerName, session.MountSourcesRemedy(s.containerName, false)); err != nil {
					return err
				}
				// Reconcile the kernel-surface policy while the container is
				// stopped — the only window where security.nesting and the
				// syscall deny list can change — so a persistent container
				// converges to the current config (mirrors the shell reuse path).
				// Fail-closed: abort the restart rather than boot a container
				// whose hardening config could not be brought to the desired
				// state. Skips the write when the config already matches.
				changed, reconcileErr := container.ReconcileKernelSurfacePolicy(s.containerName, hardening)
				if reconcileErr != nil {
					return fmt.Errorf("could not reconcile docker/kernel-hardening settings: %w", reconcileErr)
				}
				if changed {
					// Never silent: this rewrite also resets any manual `incus
					// config set` hardening back to policy (mirrors setup.go).
					logFn("Reconciled docker/kernel-hardening settings to the current config (any manual security.nesting/syscalls overrides were reset)")
				}
				if err := session.ReconcileLimits(s.containerName, a.cfg.Incus.Project, &a.cfg.Limits, logFn); err != nil {
					return err
				}
				if err := session.ReconcileNICSecurity(s.containerName, a.cfg.Network.Mode, logFn); err != nil {
					return err
				}
				if err := session.ApplyNICEgressLimit(s.containerName, session.EgressRate(&a.cfg.Limits)); err != nil {
					return err
				}
				// A persistent container from an older coi lacks the keys.
				if _, err := container.ConfigSetIfChanged(context.Background(), s.containerName, session.WorkspaceConfigKey, s.absWorkspace); err != nil {
					logFn(fmt.Sprintf("Warning: Failed to set workspace metadata: %v", err))
				}
				if err := container.SetPersistent(context.Background(), s.containerName, true); err != nil {
					logFn(fmt.Sprintf("Warning: Failed to set persistence metadata: %v", err))
				}
				// Reconcile only turns protection ON (see the shell reuse path):
				// a config edit back to false never silently unprotects.
				if a.cfg.Container.IsDeleteProtectionEnabled() {
					if err := container.SetDeleteProtection(context.Background(), s.containerName, true); err != nil {
						logFn(fmt.Sprintf("Warning: Failed to set delete protection: %v", err))
					}
				} else if container.DeleteProtectedLocal(context.Background(), s.containerName) {
					logFn("Note: " + session.DeleteProtectionNote(s.containerName))
				}
				s.containerWorkspace = mgr.GetWorkspacePath()
				layout, wtErr := session.ResolveGitWorktree(s.absWorkspace)
				if wtErr != nil {
					// The layout also feeds the shift decision below; losing it
					// silently would drop the common dir's vote (#683).
					logFn(fmt.Sprintf("Warning: git worktree not resolved (%v); its git dirs are skipped by the UID-mapping check and git commands may fail in the container", wtErr))
				}
				s.gitWorktree = layout
				// Strip BEFORE deciding the mapping (matching the shell reuse
				// path in session.Setup): the conversion scan inside
				// ResolveReuseUIDMapping then never enumerates security devices
				// that are about to be re-created with the new flag anyway.
				//
				// The reconciler keeps devices that would be re-added identically
				// (the usual reuse: same workspace, same config) instead of a
				// remove + add round trip per device; devices whose host source
				// vanished are removed right here, before anything else (#610).
				secDevices := session.NewSecurityDeviceReconciler(mgr, logFn)
				// Apply the fresh-launch mapping decision to the reused container,
				// mirroring the shell reuse path: an existing raw.idmap wins over
				// the config (#685), and creation-time shift=true devices are
				// converted when the decision is raw.idmap (#683 — the reactive
				// #678 fallback never fires on OrbStack ≥2.2.2's silent breakage).
				s.useShift = session.ResolveReuseUIDMapping(s.containerName, session.MountSources(s.absWorkspace, s.mountConfig, session.WorktreeSources(layout)...), a.cfg.Incus.DisableShift, logFn)
				// On reuse, [[mounts]] devices persist from creation and are never
				// re-added, so a changed per-mount `shift` is a silent no-op. Warn
				// when an attached mount device's shift drifts from the current
				// config (#604), mirroring the shell reuse path.
				if s.mountConfig != nil {
					session.WarnMountShiftDrift(s.containerName, s.mountConfig.Mounts, logFn)
				}
				// A named session (session_name) can be reused from a different
				// workspace location than the container was created with — the
				// persisted workspace device then points at the old source and
				// must be replaced before applySecurityMounts derives overlays
				// from the container-side workspace path.
				if cwp, moved, err := session.RemountMovedWorkspace(mgr, s.absWorkspace, a.cfg.Paths.PreserveWorkspacePath, layout, s.useShift, logFn); err != nil {
					return err
				} else if moved {
					s.containerWorkspace = cwp
				}
				if err := session.AttachMissingToolDataMounts(mgr, s.mountConfig, s.useShift, logFn); err != nil {
					return err
				}
				secErr := a.applySecurityMounts(secDevices, s.absWorkspace, s.containerWorkspace, s.containerName, s.useShift, layout, s.nestedGitScan)
				secDevices.Finish() // before the start: drop devices not requested this run
				s.securityAppliedAt = time.Now()
				return secErr
			}

			s.mgr = mgr
			// The teardown pairs with THIS phase's acquisitions: the pre-start
			// hook applies host-side immutable flags (chattr +i on protected
			// paths inside the workspace), so their removal belongs here — not in
			// a later phase whose teardown never registers if that phase (or this
			// one) fails first. Leaked +i flags make the workspace undeletable
			// (pytest tmpdir cleanup EPERM).
			teardown := func() {
				logFn := stderrLogFn
				session.RemoveImmutable(s.containerName, logFn)
				a.endRunContainer(s.mgr, s.containerName, !s.networkApplied)
			}

			stopLaunch := timing.Start(timing.CatStep, "launch-or-reuse")
			launchErr := launchOrReuseContainer(ctx, mgr, s.img, a.cfg.Container.StoragePool, s.containerName, containerExists, a.persistent, preStart, preRestart, hardening)
			stopLaunch()
			// The slot is now visibly ours (container created and running) or
			// the launch failed: either way a concurrent launch may go ahead.
			if s.releaseLaunchLock != nil {
				s.releaseLaunchLock()
			}
			if launchErr != nil {
				// No teardown on a failed launch: launchOrReuseContainer already
				// removed the half-created container when it was safe to (never a
				// running one — a concurrent invocation may own it), and the
				// teardown's unconditional delete must not fire on a container
				// that may not be ours. Only the immutable flags the pre-start
				// hook may have applied need releasing here.
				logFn := stderrLogFn
				session.RemoveImmutable(s.containerName, logFn)
				return nil, launchErr
			}

			// From here the container is definitively ours (we created or
			// restarted it) — register the teardown, including alongside an
			// error: the pipeline registers teardowns returned with a failed Run.

			// Block egress immediately after first boot, before the container's
			// init can phone home, until the real isolation rules land in
			// apply-network (which removes this temporary rule). Shell parity
			// (#726 follow-up). Only for non-open modes: open opts into
			// unrestricted egress, and no open-mode path removes a boot block
			// (applyNetworkIsolation's open path, also ApplyOpenMetadataBlock),
			// so installing one there would strand the container with no
			// network. Fail closed.
			if err := a.applyRunBootIsolation(s.containerName); err != nil {
				return teardown, err
			}

			if err := applyContainerAlias(s.effectiveAlias, s.containerName, s.absWorkspace); err != nil {
				return teardown, err
			}

			return teardown, nil
		},
	}
}

// applyRunBootIsolation blocks the container's egress right after boot until
// apply-network installs the real rules (see launchContainerRunPhase). Open
// mode is a no-op: nothing on the run path removes a boot block there, so
// installing one would strand the container with no network.
func (a *App) applyRunBootIsolation(containerName string) error {
	m := a.cfg.Network.Mode
	if m == "" || m.IsOpen() {
		return nil
	}
	if err := network.ApplyBootIsolation(containerName, m); err != nil {
		return fmt.Errorf("boot network block failed in %s mode; refusing to run with an unprotected boot window: %w", m, err)
	}
	return nil
}

// configureContainerRunPhase waits for the container to be ready and remaps
// the code user's UID/GID if configured. Resource limits and disk devices
// (workspace, additional mounts, security + secret overlays) and the immutable
// flags are the launch phase's job now — attached by its pre-start hook,
// released by its teardown (#534); only the wasRestarted reuse path resolves
// its existing workspace mount path here.
func (a *App) configureContainerRunPhase(s *runState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "configure-container",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			logFn := stderrLogFn

			// ctx is the pipeline's signal-cancelled context (run.go's
			// NotifyContext), so Ctrl+C aborts the wait instead of polling
			// out the window against a container teardown already deleted.
			if err := session.WaitForReady(ctx, s.mgr, a.cfg.Container.ReadyTimeoutSeconds(), logFn); err != nil {
				return nil, session.AnnotateReadyTimeout(err, &a.cfg.Limits)
			}

			// Configure the Docker bridge CIDR whenever Docker is enabled — on
			// reuse too, not only fresh launches: a persistent container flipped
			// from docker=false to docker=true has no daemon.json yet, so gating
			// on !wasRestarted would leave dockerd on its default 172.17/16
			// bridge. The write is idempotent.
			if a.hardeningPolicy().DockerEnabled() {
				if err := session.ConfigureDockerDaemon(s.mgr, logFn); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to configure Docker daemon: %v\n", err)
				}
			}
			if err := sizeTmpfsAndRemapUser(s.mgr, &a.cfg.Limits, s.wasRestarted, logFn); err != nil {
				return nil, err
			}
			// Before anything runs as the code user. Turning sudo back on rides
			// along with the timezone exec in apply-network.
			if !a.cfg.Security.IsPasswordlessSudoEnabled() {
				if err := session.DisableSudo(s.mgr, logFn); err != nil {
					return nil, err
				}
			}

			// Git commit identity + [[credentials]], applied the same way the
			// shell path does so `coi run -- git commit`/credential-consuming
			// scripts behave identically (#726 follow-up). Applied on reuse too,
			// not just fresh launches: the shell path re-applies the git identity
			// on reuse (setup.go runs it outside its fresh-only block) but seeds
			// [[credentials]] only on a fresh, non-resume launch, and the helpers
			// are idempotent (SetupGitIdentityReadonly re-mounts, SetupGitIdentity
			// re-writes, SetupCredentials re-pushes) — so a reused persistent
			// container picks up identity/credential config changes made since it
			// was created, instead of silently keeping stale values.
			homeDir := "/home/" + container.CodeUser
			gitID := resolveGitIdentity(&a.cfg.Git)
			stripAttribution := a.cfg.Git.IsStripAttributionEnabled()
			readonlyLock := a.cfg.Git.IsReadonlyEnabled() && gitID.Complete()
			identityLock := readonlyLock
			guardBranches := a.cfg.Git.EffectiveProtectedBranches()
			guardOn := len(guardBranches) > 0
			// core.hooksPath must be installed when ANY hook policy is active: the
			// strip hook, the identity re-stamp hook, or the branch guard (they
			// share the one hook dir).
			hooksPath := ""
			if stripAttribution || identityLock || guardOn {
				hooksPath = session.GitHooksDir
			}
			if readonlyLock {
				// Fail closed: the user asked to lock the identity read-only.
				// core.hooksPath for the hooks rides inside the mounted gitconfig
				// (a live `git config --global` would fail against the read-only
				// mount).
				if err := session.SetupGitIdentityReadonly(s.mgr, homeDir, gitID, hooksPath); err != nil {
					return nil, fmt.Errorf("git.readonly: could not lock the commit identity read-only: %w", err)
				}
			} else {
				// Guard + identity + hooks (strip #788, identity re-stamp, branch
				// guard) or the stale core.hooksPath cleanup — one exec, as on the
				// shell path.
				session.SetupWritableGitConfig(s.mgr, homeDir, gitID, stripAttribution, a.cfg.Git.StripAttributionPatterns, identityLock, guardBranches, logFn)
			}
			// Read-only gitconfig: the hook dir is still needed; core.hooksPath
			// rides inside the mounted gitconfig.
			if readonlyLock && (stripAttribution || identityLock || guardOn) {
				session.SetupGitHooks(s.mgr, homeDir, gitID, stripAttribution, a.cfg.Git.StripAttributionPatterns, identityLock, false, guardBranches, logFn)
			}
			// Layer 1: pin GIT_AUTHOR_*/GIT_COMMITTER_* container-level env so a
			// `-c user.*` override loses; no-op / unset when identity isn't locked.
			session.ApplyGitIdentityContainerEnv(ctx, s.containerName, gitID, identityLock, logFn)
			// Claude source-level layer for the same policy
			// (empty commit/PR attribution via managed settings) — it also covers
			// the hook's two blind spots (local core.hooksPath repos, commits
			// with --no-verify). Auto-mode suppression stays off here: the run
			// pipeline never needed it (#764 concerns interactive sessions).
			if a.cfg.Tool.Name == "claude" {
				session.SetupClaudeManagedSettings(s.mgr, false, stripAttribution, logFn)
			}
			// Credentials are copied before the wait so a slow-but-healthy DHCP
			// overlaps with them, like the disk/config steps above.
			copied, err := session.SetupCredentials(s.mgr, homeDir, s.credentialConfig, logFn)
			if err != nil {
				return nil, fmt.Errorf("failed to set up credentials: %w", err)
			}
			s.copiedCredentials = copied
			// The container needs its IPv4 address before the steps below: a
			// lost DHCP exchange is renewed here, and the container restarted
			// once if that fails. The steps above overlap with a slow DHCP. A
			// restart keeps what they wrote to disk or to the Incus config, but
			// clears /tmp and /run, where a credential may live, so the
			// credentials are copied again after a restart. run refuses a
			// running container, so this command started it and may restart it.
			restarted := false
			if err := ensureContainerAddress(ctx, s.containerName, session.AddressWaitOptions{
				Network:    &a.cfg.Network,
				MayRestart: true,
				Isolate: func() error {
					restarted = true
					return a.applyRunBootIsolation(s.containerName)
				},
				ReadyTimeout: a.cfg.Container.ReadyTimeoutSeconds(),
				Logger:       logFn,
			}); err != nil {
				// The launch phase's teardown (endRunContainer) lifts the
				// boot isolation after it has stopped or deleted the
				// container; the wait itself must not, so a container that
				// keeps running keeps its isolation.
				return nil, err
			}
			if restarted {
				if s.copiedCredentials, err = session.SetupCredentials(s.mgr, homeDir, s.credentialConfig, logFn); err != nil {
					return nil, fmt.Errorf("failed to set up credentials: %w", err)
				}
			}

			// Disk devices (workspace, additional mounts, security + secret masks)
			// and the UID mapping were applied by the launch phase's pre-start
			// hook, BEFORE first start — so raw.idmap takes effect at boot (#530)
			// and a device on an idmap-incompatible filesystem (virtiofs) fails
			// the start where the isolation fallback covers it (#534). Only a
			// reused persistent container has work left here: resolve its existing
			// workspace mount path from the container config.
			// Reuse needs no work here: preRestart already resolved
			// s.containerWorkspace (including the moved-workspace remount) and
			// re-applied the security devices; re-reading the device here would
			// only mask a half-failed remount behind the "/workspace" fallback.

			// No teardown: the immutable-flag removal moved to the launch phase's
			// teardown, alongside the pre-start hook that now applies them —
			// so it runs even when a later phase (this one included) fails
			// before registering anything.
			return nil, nil
		},
	}
}

// applyNetworkRunPhase forwards the SSH agent and any configured [[sockets]],
// installs network isolation rules, configures the timezone, trusts mise
// config and plants the canary files. Its teardown removes the firewall rules
// before the container is deleted.
func (a *App) applyNetworkRunPhase(s *runState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "apply-network",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			s.socketEnv = a.applyForwardSockets(s.mgr, s.socketConfig, s.containerName, s.wasRestarted)

			// Publish [ports] on the host (localhost:<port> -> container)
			// and expose the mapping to the command env (COI_PORTS /
			// COI_PORT_<NAME>).
			logFn := stderrLogFn
			_, portsEnv := session.PublishResolvedPorts(s.mgr, s.resolvedPorts, logFn)
			for k, v := range portsEnv {
				if s.socketEnv == nil {
					s.socketEnv = map[string]string{}
				}
				s.socketEnv[k] = v
			}

			nm, err := a.applyNetworkIsolation(ctx, s.containerName)
			if err != nil {
				return nil, err
			}
			s.networkApplied = true
			// Record the policy this run applies: the same saved policy the
			// unfreeze gate reads (a run container can be frozen by its
			// monitor before cleanup removes it).
			if err := writeSavedPolicy(a.cfg, s.containerName); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not save the run's network policy for coi unfreeze: %v\n", err)
			}

			// Timezone ("" = UTC, resetting a reused container), workspace
			// mise trust and the canary files in one exec. The canary skips
			// are printed: run has no session log.
			s.tz = resolveTimezone(a.cfg)
			canaries, err := session.PlanCanaries(ctx, s.containerName, "/home/"+container.CodeUser, canaryOptions(a.cfg), !s.wasRestarted, false)
			if err != nil {
				logFn(fmt.Sprintf("Warning: %v", err))
			}
			session.ConfigureTimezoneAndMiseTrust(ctx, s.mgr, s.tz, s.containerWorkspace, s.copiedCredentials, !s.wasRestarted, a.cfg.Security.IsPasswordlessSudoEnabled(), canaries, logFn)

			if nm == nil {
				return nil, nil
			}
			teardown := func() {
				if lm, ok := nm.(*network.Manager); ok {
					text, err := lm.ReportLearned("")
					if err != nil {
						fmt.Fprintf(os.Stderr, "Warning: network learn mode: %v\n", err)
					}
					if text != "" {
						fmt.Fprintf(os.Stderr, "\n%s\n", text)
					}
				}
				// Use a fresh background context for teardown: the run context
				// may already be cancelled (SIGINT), but we must still remove
				// the nftables rules before the container is deleted.
				if err := nm.Teardown(context.Background(), s.containerName); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to teardown network isolation: %v\n", err)
				}
			}
			return teardown, nil
		},
	}
}

// startMonitoringRunPhase starts the security monitors for the run
// container via the shared startSessionMonitoring helper (same watchers as an
// agent session). Threat events land in the audit log via the responder;
// diagnostics use a discard logger (run has no session log file).
func (a *App) startMonitoringRunPhase(s *runState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "start-monitoring",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			printMonitoringOffHint(a.cfg)
			teardown := a.startSessionMonitoring(ctx, s.containerName, s.absWorkspace, s.promptMode, logger.NewDiscard(), &s.monitorDaemon, &s.nftDaemon)
			masks := a.secretMaskState(s.containerName, s.securityAppliedAt)
			if masks == nil {
				return teardown, nil
			}
			stopWatch := startSecretMaskWatch(ctx, s.containerName, *masks, stderrLogFn)
			return func() {
				stopWatch()
				if teardown != nil {
					teardown()
				}
			}, nil
		},
	}
}

// runCommandPhase starts the optional timeout monitor, executes the user's
// command inside the container via incus exec, and returns any exit-code error.
func (a *App) runCommandPhase(args []string, s *runState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "run-command",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			return nil, a.runUnderTimeout(ctx, s.containerName, "Command", "Command completed successfully", func() (*container.ExitError, error) {
				// Run-script mode: execute the script straight from the workspace
				// mount — it comes from the host, nothing is pushed. It runs
				// directly, so the shebang decides the interpreter.
				execArgs := args
				if s.runScript {
					execArgs = []string{s.containerWorkspace + "/" + runScriptName}
					fmt.Fprintf(os.Stderr, "Running workspace run script: %s\n", runScriptName)
				} else {
					fmt.Fprintf(os.Stderr, "Executing: %s\n", strings.Join(args, " "))
				}

				incusArgs, err := a.runExecArgs(ctx, s.containerName, container.CodeUID, s.containerWorkspace,
					"/home/"+container.CodeUser, s.tz, s.socketEnv, execArgs)
				if err != nil {
					return nil, err
				}

				// Streamed exec: output appears live (a long build isn't silent
				// until completion) and stdin is connected for piped input.
				if err := container.IncusExecStreamedContext(ctx, incusArgs...); err != nil {
					if exitErr, ok := err.(*container.ExitError); ok {
						return exitErr, nil
					}
					return nil, fmt.Errorf("command failed: %w", err)
				}
				return nil, nil
			})
		},
	}
}

// startRunTimeoutMonitor starts the [limits.runtime] max_duration monitor for a
// run container, or returns nil when no max_duration is configured. Shared by
// the command and prompt run phases. Call Stop() on the result when done. The
// monitor logs to stderr, so a run stopped at max_duration says so.
func (a *App) startRunTimeoutMonitor(ctx context.Context, containerName string) *limits.TimeoutMonitor {
	if a.cfg.Limits.Runtime.MaxDuration == "" {
		return nil
	}
	maxDur, _ := limits.ParseDuration(a.cfg.Limits.Runtime.MaxDuration)
	autoStop := config.BoolVal(a.cfg.Limits.Runtime.AutoStop)
	if a.cfg.Limits.Runtime.AutoStop == nil {
		autoStop = true
	}
	stopGraceful := config.BoolVal(a.cfg.Limits.Runtime.StopGraceful)
	mon := limits.NewTimeoutMonitor(ctx, containerName, maxDur, autoStop, stopGraceful, a.cfg.Incus.Project, logger.NewStderr())
	mon.Start()
	return mon
}

// runUnderTimeout runs fn under the [limits.runtime] max_duration monitor and
// maps its result to coi run's exit. When the monitor stopped the container it
// returns ExitMaxDuration whatever fn returned: a command may exit 0 on
// SIGTERM, and a prompt run may fail before its agent starts. Otherwise a
// failed exec (fn's ExitError) returns the exit code of the command or agent
// (who), and success prints doneMsg.
func (a *App) runUnderTimeout(ctx context.Context, containerName, who, doneMsg string, fn func() (*container.ExitError, error)) error {
	mon := a.startRunTimeoutMonitor(ctx, containerName)
	if mon != nil {
		defer mon.Stop()
	}
	exitErr, err := fn()
	if mon != nil {
		mon.Stop()
		if mon.Fired() {
			fmt.Fprintf(os.Stderr, "\n%s stopped: max_duration reached\n", who)
			return &ExitCodeError{Code: ExitMaxDuration}
		}
	}
	if exitErr != nil {
		fmt.Fprintf(os.Stderr, "\n%s exited with code %d\n", who, exitErr.ExitCode)
		return &ExitCodeError{Code: exitErr.ExitCode}
	}
	if err == nil {
		fmt.Fprintf(os.Stderr, "\n%s\n", doneMsg)
	}
	return err
}

// runPromptPhase runs the AI agent headlessly with a predefined prompt and
// propagates its exit code (#701). It seeds the agent's auth/context/model env
// (which the lean run pipeline otherwise skips), stages the prompt into a
// container file so arbitrary text never touches the command line, builds the
// tool's headless (print-mode) launch command, and execs it through `bash -c`,
// which feeds the prompt file to the agent.
func (a *App) runPromptPhase(s *runState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "run-prompt",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			return nil, a.runUnderTimeout(ctx, s.containerName, "Agent", "Prompt run completed successfully", func() (*container.ExitError, error) {
				// The tool was resolved and validated (a prompt-mode tool,
				// non-interactive) in resolvePromptMode; reuse it rather than
				// rebuilding.
				t := s.promptTool
				if t == nil {
					return nil, fmt.Errorf("internal error: prompt tool was not resolved before run-prompt phase")
				}

				// Resolve the uid the agent runs as and the home its runs dir lives
				// under (code user, or root when the image has none).
				uid, homeDir, err := toolSpecUserHome(s.mgr)
				if err != nil {
					return nil, err
				}

				// Seed tool auth + context + model/effort env, exactly as an
				// interactive `coi shell` session does — the lean run pipeline skips
				// this, but a headless agent needs it to authenticate and load context.
				hostHome, err := os.UserHomeDir()
				if err != nil {
					return nil, fmt.Errorf("failed to resolve host home directory: %w", err)
				}
				var cliConfigPath string
				if dirName := t.ConfigDirName(); dirName != "" {
					// VM-aware: fall back to the shared macOS home under Colima/Lima/
					// OrbStack when the guest home lacks the tool config dir, matching
					// the interactive `coi shell` seeding path (#817).
					var configFiles []string
					if tcf, ok := t.(tool.ToolWithConfigDirFiles); ok {
						configFiles = tcf.EssentialConfigFiles()
					}
					// Headless run path: no interactive Keychain hint here (an
					// orchestrator consumes this output); the hint is shell-only (#818).
					cliConfigPath, _ = vmhost.HostToolConfigDir(hostHome, dirName, configFiles)
				}
				seedResult := &session.SetupResult{
					Manager:                s.mgr,
					ContainerName:          s.containerName,
					ContainerWorkspacePath: s.containerWorkspace,
					HomeDir:                homeDir,
					Timezone:               s.tz,
				}
				seedOpts := session.SetupOptions{
					Tool:          t,
					CLIConfigPath: cliConfigPath,
					LimitsConfig:  &a.cfg.Limits,
					Persistent:    a.persistent,
					Skills:        a.cfg.Tool.Skills,
					Logger:        stderrLogFn,
					Context: session.ContextOptions{
						Auto:             a.cfg.Tool.AutoContext,
						JSON:             a.cfg.Tool.ContextJSON,
						FilePath:         a.cfg.Tool.ContextFile,
						JSONFilePath:     a.cfg.Tool.ContextJSONFile,
						ProfileFile:      a.cfg.ProfileContextFile,
						ForwardedEnvVars: resolveForwardedEnvVarNames(a.cfg.Defaults.ForwardEnv),
					},
					Network: session.NetworkOptions{
						Config: &a.cfg.Network,
					},
					// The branch guard is active on this run (installed earlier via
					// SetupGitHooks); surface it in the generated context so a headless
					// agent knows from startup not to commit/push to a protected branch.
					Git: session.GitOptions{
						ProtectedBranches: a.cfg.Git.EffectiveProtectedBranches(),
					},
					Security: a.seedSecurityOptions(),
				}
				if err := session.SeedToolConfigForRun(ctx, seedResult, seedOpts); err != nil {
					return nil, err
				}

				// Stage the prompt as an in-container file owned by the run user
				// (shared runs-dir helper with `coi tool spec`).
				runsDir, err := ensureContainerRunsDir(s.mgr, homeDir, uid)
				if err != nil {
					return nil, err
				}
				promptPath := filepath.Join(runsDir, s.promptSessionID+".prompt")
				if err := s.mgr.CreateFileWithOwner(promptPath, s.promptText, uid, uid, "0600"); err != nil {
					return nil, fmt.Errorf("failed to stage prompt file in container: %w", err)
				}

				script, err := buildPromptRunScript(t, s.promptSessionID, promptPath)
				if err != nil {
					return nil, err
				}

				// incus exec as the run user; route through a non-login shell so the
				// command's prompt-file redirect works without sourcing profile
				// scripts (whose stdout would pollute the agent's output).
				// HOME is pinned to the resolved home so it matches where the tool
				// config was seeded (matters for a no-code-user/root image). Model and
				// effort reach the agent via SeedToolConfigForRun (container-level env
				// + settings.json), so no per-exec tool env is needed here.
				incusArgs, err := a.runExecArgs(ctx, s.containerName, uid, s.containerWorkspace,
					homeDir, s.tz, s.socketEnv, []string{"bash", "-c", script})
				if err != nil {
					return nil, err
				}

				// A ToolWithHeadlessPrompt tool (opencode) creates its own session
				// id, so coi's id would mislead there.
				if _, ok := t.(tool.ToolWithHeadlessPrompt); ok {
					fmt.Fprintf(os.Stderr, "Running headless prompt with %s...\n", t.Name())
				} else {
					fmt.Fprintf(os.Stderr, "Running headless prompt with %s (session %s)...\n", t.Name(), s.promptSessionID)
				}
				if err := container.IncusExecStreamedContext(ctx, incusArgs...); err != nil {
					if exitErr, ok := err.(*container.ExitError); ok {
						return exitErr, nil
					}
					return nil, fmt.Errorf("headless prompt run failed: %w", err)
				}
				return nil, nil
			})
		},
	}
}

// sizeTmpfsAndRemapUser applies an explicit [limits.disk] tmpfs_size the same
// way the shell path does, so a profile's /tmp sizing applies to `coi run` too,
// and a restarted persistent container gets the current size or loses one no
// longer set — the container is running now (#728/#769). Both also get the
// /tmp cleanup limits. A fresh container also gets its code user remapped,
// only when the configured UID differs from the image default and the image
// actually has the code user (probed at runtime, since custom images built
// FROM coi-default also inherit it).
func sizeTmpfsAndRemapUser(mgr container.ContainerManager, limitsCfg *config.LimitsConfig, wasRestarted bool, logFn func(string)) error {
	session.ApplyTmpCleanup(mgr, limitsCfg, logFn)
	if wasRestarted {
		session.ReapplyTmpfsSizing(mgr, limitsCfg, logFn)
		return nil
	}
	session.ApplyTmpfsSizing(mgr, limitsCfg, logFn)
	if container.CodeUID == 1000 {
		return nil
	}
	hasCodeUser, err := session.DetectCodeUser(mgr, container.CodeUser)
	if err != nil {
		return fmt.Errorf("probe container for %s user before UID/GID remap: %w", container.CodeUser, err)
	}
	if !hasCodeUser {
		return nil
	}
	return session.RemapContainerUser(mgr, logFn, "the home-directory ownership walk hit a read-only mount")
}

// buildPromptRunScript builds the headless (print-mode) launch command for
// coi run --prompt, guarded so a tool missing from the image says so, and
// followed by a cleanup that removes the staged prompt file once the agent
// exits. A fresh session per fire (Resume:false) is the right cron default —
// deterministic, no accumulating conversation state.
func buildPromptRunScript(t tool.Tool, sessionID, promptPath string) (string, error) {
	argv, outOfBand, err := buildToolLaunchArgv(t, tool.LaunchSpec{
		SessionID:  sessionID,
		PromptFile: promptPath,
		Print:      true,
	})
	if err != nil {
		return "", err
	}
	if outOfBand != "" {
		// Tool can't embed the prompt in argv and coi run has no
		// orchestrator to deliver it out-of-band.
		return "", &ExitCodeError{Code: 2, Message: fmt.Sprintf(
			"tool %q cannot run a prompt headlessly via coi run", t.Name())}
	}
	// Remove the staged prompt once this fire's agent exits (any code, or a
	// missing tool), so a persistent container does not keep one file per
	// fire; rc carries the agent's exit code across the cleanup unchanged.
	// The delete cannot race a reader: the launch shell opens the prompt
	// file before the agent starts (see stdinPrompt), so the background
	// prompt reader works from an open descriptor, not the path, and an
	// agent that exits without reading leaves no reader that could still
	// open the file.
	guarded := guardToolInstalled(t.Name(), strings.Join(argv, " "))
	return guarded + "; rc=$?; rm -f -- " + container.ShellQuote(promptPath) + "; exit $rc", nil
}

// seedSecurityOptions are the security facts SeedToolConfigForRun writes into
// the headless run's sandbox context.
func (a *App) seedSecurityOptions() session.SecurityOptions {
	return session.SecurityOptions{
		// The kernel-surface flags feed injectSandboxContext's Docker
		// availability line; omitting them here (zero value = docker
		// off) would make every headless run's context claim Docker is
		// unavailable while the container actually has it (the launch
		// phase applies the real policy). Mirrors phases_shell.go.
		// The strict tier is intentionally not threaded here: this seed
		// path only drives the Docker-availability line, which depends
		// solely on DockerEnabled() — and ReduceKernelSurface already
		// reflects the strict tier (it implies the base flag). NoSudo
		// drives the sudo lines (and also turns Docker off).
		Docker:              a.cfg.Container.IsDockerEnabled(),
		ReduceKernelSurface: a.cfg.Security.IsReduceKernelSurfaceEnabled(),
		NoSudo:              !a.cfg.Security.IsPasswordlessSudoEnabled(),
	}
}

// applyRunPreBootNetwork applies a fresh `coi run` container's network
// hardening before its first boot. Harden the bridge NIC against
// egress-isolation bypass: anti-spoof the source IP/MAC (so saddr-keyed nft
// rules can't be dodged) and isolate the bridge port (no L2 reach to sibling
// containers). The shell path applies this; coi run must too, or a
// restricted/allowlist run can bypass its own egress allowlist (#726
// follow-up). Fails closed in restricted/allowlist mode. Restricted/allowlist
// also kill IPv6 from the kernel's first instant, so there is no IPv6 egress
// window before the host-side ip6 drop lands (shell parity), and pre-seed an
// IPv4-only networkd config so the link reaches "configured" and
// systemd-networkd-wait-online does not hang (#548); both non-fatal. Open mode
// opts into unrestricted egress. preBootApplied (the keys rode on `incus
// init`, Manager.PreBootApplied) skips the NIC keys and the IPv6 sysctls.
func applyRunPreBootNetwork(name string, mode config.NetworkMode, preBootApplied bool, logFn func(string)) error {
	if !preBootApplied {
		if err := session.EnableNICSecurity(name, mode, logFn); err != nil {
			return err
		}
	}
	if mode == "" || mode.IsOpen() {
		return nil
	}
	if !preBootApplied {
		if err := container.DisableIPv6AtBoot(name); err != nil {
			logFn(fmt.Sprintf("Warning: pre-boot IPv6 disable not applied: %v", err))
		}
	}
	if err := container.ConfigureNetworkdIPv4Only(name); err != nil {
		logFn(fmt.Sprintf("Warning: networkd IPv4-only config not applied: %v", err))
	}
	return nil
}
