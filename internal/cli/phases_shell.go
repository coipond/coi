package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/nftmonitor"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
	"github.com/coipond/coi/internal/vmhost"
	"github.com/spf13/cobra"
)

// shellState is the mutable state accumulated across shell pipeline phases.
// Each phase reads its inputs from state and writes its outputs back.
type shellState struct {
	aliasArg string // positional argument from cobra args[0], if given

	// After resolve-workspace
	absWorkspace string

	// After validate-env
	useTmux bool // determined from [shell.tmux] enabled config (default true)

	// After configure-session
	sessionID    string
	resumeID     string
	slotNum      int
	toolInstance tool.Tool
	sessionsDir  string
	setupOpts    session.SetupOptions // fully built options for session.Setup

	// After setup-container
	result *session.SetupResult

	// After start-monitoring
	monitorDaemon monitor.MonitorDaemon
	nftDaemon     nftmonitor.NFTMonitorDaemon

	// After run-tool
	restartAtMaxDuration bool
}

// sameDirAsCwd reports whether absPath names the current working directory.
// config.Load has then already read that directory's project config, and
// overlaying it again would merge the same file a second time, doubling list
// settings such as [[mounts]] entries that then conflict with themselves.
// A cwd that cannot be read (a deleted directory, e.g. a removed worktree)
// matches nothing: config.Load read no project config there, so overlaying
// the workspace's is correct and cannot load the same file twice.
func sameDirAsCwd(absPath string) bool {
	cwd, err := os.Getwd()
	if err != nil {
		return false
	}
	absCWD, err := filepath.Abs(cwd)
	if err != nil {
		return false
	}
	return config.SameDir(absPath, absCWD)
}

// resolveWorkspacePhase resolves the absolute workspace path from --workspace
// or alias, overlays the workspace's project config, and applies any alias
// profile/slot inherited from the registry.
func (a *App) resolveWorkspacePhase(cmd *cobra.Command, s *shellState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "resolve-workspace",
		RunFn: func(_ context.Context) (session.Teardown, error) {
			if err := validateSlotFlag(a.slot); err != nil {
				return nil, err
			}
			absWorkspace, err := filepath.Abs(a.workspace)
			if err != nil {
				return nil, fmt.Errorf("invalid workspace path: %w", err)
			}

			// When no alias is given, overlay the workspace's project config when it
			// differs from CWD (config.Load only reads from CWD).
			if s.aliasArg == "" && !sameDirAsCwd(absWorkspace) {
				if err := a.cfg.OverlayProjectConfig(absWorkspace); err != nil {
					return nil, err
				}
				container.Configure(a.cfg.Incus.Project, a.cfg.Incus.CodeUser, a.cfg.Incus.CodeUID)
			}

			// Alias resolution overrides workspace and may apply a saved profile/slot.
			if s.aliasArg != "" {
				resolved, err := alias.ResolveAliasForLaunch(s.aliasArg)
				if err != nil {
					return nil, err
				}
				if cmd.Flags().Changed("workspace") && !config.SameDir(absWorkspace, resolved.Workspace) {
					fmt.Fprintf(os.Stderr, "Warning: alias '%s' uses workspace %s; ignoring -w %s\n", s.aliasArg, resolved.Workspace, a.workspace)
				}
				absWorkspace = resolved.Workspace

				if !sameDirAsCwd(absWorkspace) {
					if err := a.cfg.OverlayProjectConfig(absWorkspace); err != nil {
						return nil, err
					}
				}

				if resolved.Profile != "" && !cmd.Flags().Changed("profile") {
					a.profile = resolved.Profile
					if err := a.cfg.ApplyProfile(a.profile); err != nil {
						return nil, err
					}
				}
				container.Configure(a.cfg.Incus.Project, a.cfg.Incus.CodeUser, a.cfg.Incus.CodeUID)
				if resolved.Slot > 0 && !cmd.Flags().Changed("slot") {
					a.slot = resolved.Slot
				}
			}

			// An explicitly requested --profile must keep winning over the
			// workspace/alias overlays for [container], [network],
			// [monitoring] and [limits.runtime] settings — otherwise a
			// project config could silently override the profile the user
			// asked for, with precedence depending on the invocation
			// directory. (The alias branch above re-applies a saved profile
			// only when --profile was NOT given, so this covers the rest.)
			if cmd.Flags().Changed("profile") && a.profile != "" {
				if err := a.cfg.ReapplyProfileOverWorkspace(a.profile); err != nil {
					return nil, err
				}
			}

			// The workspace/alias config overlays (and an alias-applied
			// profile) may set [container] persistent — PersistentPreRunE
			// computed a.persistent before they ran, so recompute it here.
			// Resume metadata (configureSessionPhase) still overrides later.
			a.persistent = a.cfg.Container.IsPersistentEnabled()
			// The overlays and the profile re-apply finalized the effective
			// [container]; validate it as Load does for its own merges.
			if err := a.cfg.ValidateContainer(); err != nil {
				return nil, &config.ConfigError{Err: err}
			}

			// After alias resolution: an alias can name the home directory too.
			if err := session.CheckWorkspaceOutsideCoiDir(absWorkspace); err != nil {
				return nil, err
			}
			s.absWorkspace = absWorkspace
			return nil, nil
		},
	}
}

// validateEnvPhase determines the effective tmux mode ([shell.tmux] enabled,
// default true) and verifies that Incus is available and at the minimum
// required version, warning below the recommended one.
func (a *App) validateEnvPhase(cmd *cobra.Command, s *shellState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "validate-env",
		RunFn: func(_ context.Context) (session.Teardown, error) {
			// Tmux mode is config-driven: [shell.tmux] enabled (default true).
			s.useTmux = a.cfg.Shell.TmuxEnabled()

			if err := checkIncus(); err != nil {
				return nil, err
			}
			if warning := container.CheckKernelVersion(); warning != "" {
				fmt.Fprintf(os.Stderr, "%s\n", warning)
			}
			return nil, nil
		},
	}
}

// configureSessionPhase assembles all session options: chooses the tool,
// determines the sessions directory, resolves the resume ID, allocates a
// slot, and constructs the SetupOptions for the container.
//
//nolint:gocyclo // Many configuration paths — sequential by design
func (a *App) configureSessionPhase(cmd *cobra.Command, s *shellState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "configure-session",
		RunFn: func(ctx context.Context) (_ session.Teardown, retErr error) {
			ti, err := getConfiguredTool(a.cfg)
			if err != nil {
				return nil, err
			}
			s.toolInstance = ti

			homeDir, err := os.UserHomeDir()
			if err != nil {
				return nil, fmt.Errorf("failed to get home directory: %w", err)
			}
			baseDir := filepath.Join(homeDir, ".coi")
			sessionsDir := session.GetSessionsDir(baseDir, ti)
			if err := os.MkdirAll(sessionsDir, 0o755); err != nil {
				return nil, fmt.Errorf("failed to create sessions directory: %w", err)
			}
			s.sessionsDir = sessionsDir

			resumeID, metadata, err := a.resolveResumeAndProfile(cmd, sessionsDir, s.absWorkspace)
			if err != nil {
				return nil, err
			}
			// The last profile is applied: canary_paths is final.
			if err := a.cfg.ValidateCanaryPaths(s.absWorkspace); err != nil {
				return nil, err
			}
			s.resumeID = resumeID
			resumeFlagSet := cmd.Flags().Changed("resume") || cmd.Flags().Changed("continue")

			// Inherit persistent flag and slot from session metadata.
			var resumeSlot int
			if metadata != nil {
				// Session metadata records how the session was actually
				// created and is the default on resume — but an EXPLICIT
				// [container] persistent in the effective config wins, so
				// a user can still convert a session's mode (with the
				// --persistent flag removed, config is the only lever;
				// unconditional metadata would make ephemeral-ness sticky
				// forever, re-recorded into metadata on every resume).
				a.persistent = resumePersistence(a.cfg.Container, metadata.Persistent)
				if notice := resumePersistenceNotice(a.persistent, metadata.Persistent); notice != "" {
					fmt.Fprintln(os.Stderr, notice)
				}
				if !cmd.Flags().Changed("slot") {
					if _, origSlot, err := session.ParseContainerName(metadata.ContainerName); err == nil {
						resumeSlot = origSlot
					}
				}
			}

			// Generate or reuse session ID.
			if resumeID != "" {
				s.sessionID = resumeID
			} else {
				id, err := session.GenerateSessionID()
				if err != nil {
					return nil, err
				}
				s.sessionID = id
			}

			// The mount, socket, credential and port config is parsed and checked
			// before the launch lock, the slot choice and the image build below:
			// a build can take minutes and would only end in a refusal.
			mountConfig, err := ParseMountConfig(a.cfg)
			if err != nil {
				return nil, fmt.Errorf("invalid mount configuration: %w", err)
			}
			// Tool data (opencode's session DB/snapshots) persists on the host
			// outside the workspace (#929).
			mountConfig = session.WithToolDataMounts(mountConfig, baseDir, ti, s.absWorkspace)
			socketConfig, err := ParseSocketConfig(a.cfg)
			if err != nil {
				return nil, fmt.Errorf("invalid socket configuration: %w", err)
			}
			credConfig, err := ParseCredentialConfig(a.cfg)
			if err != nil {
				return nil, fmt.Errorf("invalid credential configuration: %w", err)
			}
			portConfig := ParsePortConfig(a.cfg)
			// Untrusted mounts/sockets are gated at the session.Setup chokepoint
			// (combined trust fingerprint over both); pass them through unfiltered.
			if err := session.ValidateMounts(mountConfig); err != nil {
				return nil, fmt.Errorf("mount validation failed: %w", err)
			}
			// Refuse a kept mount that exposes coi's own directory before any
			// container work (the Setup gate runs after a stopped container
			// was already restarted).
			if !a.cfg.Security.IsAllowCoiDirMountsEnabled() {
				if err := session.CheckMountSources(session.TrustedForwarding{
					Mounts:      mountConfig,
					Sockets:     socketConfig,
					Credentials: credConfig,
					Ports:       portConfig,
				}, s.absWorkspace); err != nil {
					return nil, err
				}
			}

			// Serialise slot selection with concurrent launches of the same
			// workspace/session_name until our container is up (see
			// session.AcquireLaunchLock); released via SetupOptions.OnContainerUp,
			// or below / at teardown if anything fails first.
			releaseLaunchLock, err := session.AcquireLaunchLock(ctx, s.absWorkspace, a.sessionName(), func(m string) { fmt.Fprintln(os.Stderr, m) })
			if err != nil {
				return nil, err
			}
			defer func() {
				if retErr != nil {
					releaseLaunchLock()
				}
			}()

			slotNum, err := a.chooseShellSlot(s.absWorkspace, resumeSlot)
			if err != nil {
				return nil, err
			}
			s.slotNum = slotNum

			// Resolve image and auto-build if needed.
			img := ResolveImageName(a.cfg)
			if err := AutoBuildIfNeeded(a.cfg, a.autoBuildProfile(), img); err != nil {
				return nil, err
			}
			if err := CheckAndReportStaleBase(a.cfg, a.autoBuildProfile(), img); err != nil {
				return nil, err
			}
			// Validate the configured storage pool up front (matching coi run),
			// so a typo fails clearly instead of the container silently landing
			// on the default pool (#726).
			if err := container.ValidateStoragePool(a.cfg.Container.StoragePool); err != nil {
				return nil, err
			}

			// Build config-derived options. The last config merge is done: add the
			// approved allowed_domains of project sources before the network
			// config is read.
			unapprovedDomains := a.gateNetworkDomains(a.cfg)
			networkConfig := a.cfg.Network
			limitsConfig := &a.cfg.Limits
			var protectedPaths []string
			if !a.cfg.Security.DisableProtection {
				protectedPaths = a.cfg.Security.GetEffectiveProtectedPaths()
			}
			protectedPaths = filterWritableGitHooks(protectedPaths, a.cfg)

			var cliConfigPath string
			if configDirName := ti.ConfigDirName(); configDirName != "" {
				// VM-aware: inside a Colima/Lima/OrbStack Mac VM this falls back to
				// the config dir under the shared macOS home when the guest home has
				// none, so tool credentials seed correctly (#817).
				var configFiles []string
				if tcf, ok := ti.(tool.ToolWithConfigDirFiles); ok {
					configFiles = tcf.EssentialConfigFiles()
				}
				var vmKind vmhost.Kind
				cliConfigPath, vmKind = vmhost.HostToolConfigDir(homeDir, configDirName, configFiles)
				// macOS: if the tool's credential lives in the Keychain (no file to
				// seed), tell the user how to materialize it on the Mac (#818). Stay
				// quiet for env-based auth (API key / OAuth token) or a resumed session (already logged in).
				printMacKeychainHint(ti, cliConfigPath, vmKind,
					envAuthConfigured(a.cfg.Defaults.ForwardEnv, a.cfg.Defaults.Environment), resumeFlagSet)
			}

			resolvedForwardedEnvVars := resolveForwardedEnvVarNames(a.cfg.Defaults.ForwardEnv)
			resolvedTimezone := resolveTimezone(a.cfg)

			if a.cfg.Container.Alias != "" {
				if err := alias.ValidateAlias(a.cfg.Container.Alias); err != nil {
					return nil, fmt.Errorf("invalid container alias: %w", err)
				}
			}

			cfgEnvValues, cfgEnvNames := a.configEnv()
			s.setupOpts = session.SetupOptions{
				OnContainerUp:         releaseLaunchLock,
				WorkspacePath:         s.absWorkspace,
				SessionName:           a.sessionName(),
				Image:                 img,
				StoragePool:           a.cfg.Container.StoragePool,
				Persistent:            a.persistent,
				DeleteProtection:      a.cfg.Container.IsDeleteProtectionEnabled(),
				FreshToolMemory:       a.cfg.Tool.Memory == config.ToolMemoryFresh,
				Skills:                a.cfg.Tool.Skills,
				SessionID:             s.sessionID,
				ResumeFromID:          resumeID,
				Slot:                  slotNum,
				ProfileName:           a.profile,
				ProfileFromDefault:    a.profileFromDefault,
				MountConfig:           mountConfig,
				UntrustedRefusals:     a.cfg.UntrustedRefusals(),
				UnapprovedDomains:     unapprovedDomains,
				CredentialConfig:      credConfig,
				ConfigEnv:             cfgEnvValues,
				ConfigEnvNames:        cfgEnvNames,
				SessionsDir:           sessionsDir,
				CLIConfigPath:         cliConfigPath,
				Tool:                  ti,
				PermissionMode:        string(a.cfg.Tool.PermissionMode),
				DisableShift:          a.cfg.Incus.DisableShift,
				LimitsConfig:          limitsConfig,
				IncusProject:          a.cfg.Incus.Project,
				PreserveWorkspacePath: a.cfg.Paths.PreserveWorkspacePath,
				ContainerName:         containerName,
				Timezone:              resolvedTimezone,
				Alias:                 a.cfg.Container.Alias,
				ReadyTimeout:          a.cfg.Container.ReadyTimeoutSeconds(),
				Git: session.GitOptions{
					Identity:                 resolveGitIdentity(&a.cfg.Git),
					Readonly:                 a.cfg.Git.IsReadonlyEnabled(),
					StripAttribution:         a.cfg.Git.IsStripAttributionEnabled(),
					StripAttributionPatterns: a.cfg.Git.StripAttributionPatterns,
					ProtectedBranches:        a.cfg.Git.EffectiveProtectedBranches(),
				},
				Security: session.SecurityOptions{
					ProtectedPaths:            protectedPaths,
					Config:                    &a.cfg.Security,
					SecretPaths:               a.cfg.Security.SecretPaths,
					HostImmutable:             a.cfg.Security.IsHostImmutableEnabled(),
					Docker:                    a.cfg.Container.IsDockerEnabled(),
					ReduceKernelSurface:       a.cfg.Security.IsReduceKernelSurfaceEnabled(),
					ReduceKernelSurfaceStrict: a.cfg.Security.IsReduceKernelSurfaceStrictEnabled(),
					NoSudo:                    !a.cfg.Security.IsPasswordlessSudoEnabled(),
				},
				Network: session.NetworkOptions{
					Config:          &networkConfig,
					Ports:           portConfig,
					Sockets:         socketConfig,
					ForwardSSHAgent: config.BoolVal(a.cfg.SSH.ForwardAgent),
					StartAgentRelay: a.startAgentRelay,
				},
				Context: session.ContextOptions{
					FilePath:         a.cfg.Tool.ContextFile,
					ProfileFile:      a.cfg.ProfileContextFile,
					Auto:             a.cfg.Tool.AutoContext,
					JSON:             a.cfg.Tool.ContextJSON,
					JSONFilePath:     a.cfg.Tool.ContextJSONFile,
					ForwardedEnvVars: resolvedForwardedEnvVars,
				},
				Canaries: canaryOptions(a.cfg),
			}
			warnDockerHardeningConflict(a.cfg)
			// Teardown releases the lock if setup never reached container-up.
			return func() { releaseLaunchLock() }, nil
		},
	}
}

// setupSession is session.Setup; tests replace it.
var setupSession = session.Setup

// setupContainerPhase checks the alias for a conflict, calls session.Setup,
// registers the alias in the global registry, and saves early metadata for coi
// list. An alias conflict found after Setup undoes the container start, so the
// launch does not stay behind. Its teardown calls session.Cleanup so the
// container and session data are handled correctly on all exit paths.
func (a *App) setupContainerPhase(s *shellState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "setup-container",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			if err := checkShellAlias(a.cfg.Container.Alias, s.absWorkspace); err != nil {
				return nil, err
			}
			fmt.Fprintf(os.Stderr, "Setting up session %s...\n", s.sessionID)
			result, err := setupSession(ctx, s.setupOpts)
			if err != nil {
				return nil, fmt.Errorf("failed to setup session: %w", err)
			}
			s.result = result

			// Another launch can register the alias while this one sets up.
			// Undo the start: a failing phase returns no teardown, so nothing
			// else would remove the container or its immutable flags.
			if err := a.registerShellAlias(s.absWorkspace); err != nil {
				if s.result.Undo != nil {
					s.result.Undo()
				}
				return nil, err
			}

			// After the alias: a launch that fails above leaves no metadata.
			if err := a.saveEarlyMetadata(ctx, s); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to save early metadata: %v\n", err)
			}

			teardown := func() {
				fmt.Fprintf(os.Stderr, "\nCleaning up session...\n")
				if s.result.TimeoutMonitor != nil {
					s.result.TimeoutMonitor.Stop()
				}
				if err := session.Cleanup(a.shellCleanupOptions(s)); err != nil {
					fmt.Fprintf(os.Stderr, "Cleanup error: %v\n", err)
				}
			}
			return teardown, nil
		},
	}
}

// saveEarlyMetadata saves the session metadata for coi list and --resume once
// the container is set up.
func (a *App) saveEarlyMetadata(ctx context.Context, s *shellState) error {
	provenance := session.ContainerProvenance(ctx, s.result.ContainerName, Version, s.toolInstance)
	return session.SaveMetadataEarly(s.sessionsDir, s.sessionID, s.result.ContainerName, s.absWorkspace, a.persistent, a.profile, a.profileFromDefault, provenance)
}

// shellCleanupOptions returns the options for the session's cleanup, which
// saves the session data and its final metadata.
func (a *App) shellCleanupOptions(s *shellState) session.CleanupOptions {
	return session.CleanupOptions{
		ContainerName:  s.result.ContainerName,
		SessionID:      s.sessionID,
		Persistent:     a.persistent,
		ProfileName:    a.profile,
		SessionsDir:    s.sessionsDir,
		SaveSession:    true,
		Workspace:      s.absWorkspace,
		Tool:           s.toolInstance,
		NetworkManager: s.result.NetworkManager,
		SessionLogger:  s.result.Logger,
		// Bound the wait for an in-flight `close`/poweroff by the
		// same budget graceful shutdowns get everywhere else.
		ShutdownTimeout:    a.cfg.Container.ShutdownTimeoutSeconds(),
		ProfileFromDefault: a.profileFromDefault,
		ProfileFromResume:  a.profileFromResume,
		KeepOnFailedSave:   a.cfg.Container.IsKeepOnFailedSaveEnabled(),
	}
}

// startMonitoringPhase starts the session's security monitoring, runtime limit
// and secret_paths watch in a per-container supervisor (see supervise.go) that
// outlives this command. If the supervisor can't start, it falls back to
// running the monitors in-process (startSessionMonitoring, shared with the run
// pipeline), whose teardown stops them.
func (a *App) startMonitoringPhase(s *shellState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "start-monitoring",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			printMonitoringOffHint(a.cfg)
			// Hand all three to a supervisor that lives as long as the
			// container, so they keep running after this command returns
			// (--background, detach, or exiting the agent with the container
			// kept running).
			var runtime config.RuntimeLimits
			if s.setupOpts.LimitsConfig != nil {
				runtime = s.setupOpts.LimitsConfig.Runtime
			}
			masks := a.secretMaskState(s.result.ContainerName, s.result.SecurityAppliedAt)
			if needsSupervisor(a.cfg, runtime, masks) {
				already, err := startSessionSupervisor(supervisorState{
					ContainerName: s.result.ContainerName,
					WorkspacePath: s.absWorkspace,
					Incus:         a.cfg.Incus,
					Network:       a.cfg.Network,
					Monitoring:    a.cfg.Monitoring,
					Detection:     a.cfg.Detection,
					Runtime:       runtime,
					SecretMasks:   masks,
				}, s.result.Logger)
				if err == nil {
					fmt.Fprintln(os.Stderr, supervisorNotice(config.BoolVal(a.cfg.Monitoring.Enabled), runtime.MaxDuration, masks != nil, already, s.result.Logger.ErrPath()))
					// The supervisor enforces max_duration from here on.
					if s.result.TimeoutMonitor != nil {
						s.result.TimeoutMonitor.Stop()
						s.result.TimeoutMonitor = nil
					}
					return nil, nil
				}
				fmt.Fprintf(os.Stderr, "Warning: could not start the session supervisor (%v); monitoring, the runtime limit and the secret_paths watch stop when this command exits\n", err)
			}
			// No supervisor means no state write: record the policy this
			// session applies so `coi unfreeze` can rebuild it later.
			if err := writeSavedPolicy(a.cfg, s.result.ContainerName); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not save the session's network policy for coi unfreeze: %v\n", err)
			}
			teardown := a.startSessionMonitoring(ctx, s.result.ContainerName, s.absWorkspace, true, s.result.Logger, &s.monitorDaemon, &s.nftDaemon)
			if masks == nil {
				return teardown, nil
			}
			stopWatch := startSecretMaskWatch(ctx, s.result.ContainerName, *masks, func(msg string) {
				s.result.Logger.Errorf("[security] %s", msg)
			})
			return func() {
				stopWatch()
				if teardown != nil {
					teardown()
				}
			}, nil
		},
	}
}

// chooseShellSlot picks the shell session's slot: the resume slot, --slot
// (the next free one when that slot runs), or an auto-allocated one. A
// chosen container marked persistent makes the launch persistent when config
// does not set [container] persistent (see inheritPersistedContainer).
func (a *App) chooseShellSlot(workspace string, resumeSlot int) (int, error) {
	slotNum := a.slot
	switch {
	case resumeSlot > 0 && slotNum == 0:
		fmt.Fprintf(os.Stderr, "Reusing original slot %d from session\n", resumeSlot)
		if err := a.inheritPersistedContainer(session.ContainerName(workspace, a.sessionName(), resumeSlot)); err != nil {
			return 0, err
		}
		return resumeSlot, nil
	case slotNum == 0:
		return a.autoAllocateSlot(workspace, "Reusing stopped persistent container on slot %d\n")
	}
	available, err := session.IsSlotAvailable(workspace, a.sessionName(), slotNum)
	if err != nil {
		return 0, fmt.Errorf("failed to check slot availability: %w", err)
	}
	if available {
		if err := a.inheritPersistedContainer(session.ContainerName(workspace, a.sessionName(), slotNum)); err != nil {
			return 0, err
		}
		return slotNum, nil
	}
	next, err := session.AllocateSlotFrom(workspace, a.sessionName(), slotNum+1, session.MaxSlots)
	if err != nil {
		return 0, fmt.Errorf("slot %d is occupied and failed to find next available slot: %w", slotNum, err)
	}
	fmt.Fprintf(os.Stderr, "Slot %d is occupied, using slot %d instead\n", slotNum, next)
	warnNamedSessionFork(workspace, a.sessionName(), next, a.cfg.Container)
	return next, nil
}

// autoAllocateSlot picks a slot when none was given: in persistent mode the
// identity's stopped container (announced with reuseFormat), else
// allocateSlot, whose stopped container marked persistent makes the launch
// persistent.
func (a *App) autoAllocateSlot(workspace, reuseFormat string) (int, error) {
	// Persistent mode: prefer restarting the identity's stopped container
	// over allocating a fresh slot — plain AllocateSlot treats it as
	// occupying its slot, so a NAMED persistent session would fork on every
	// plain launch (state never persists, slots exhaust).
	if a.persistent {
		if reuse, ok := session.FindReusablePersistentSlot(workspace, a.sessionName(), session.MaxSlots); ok {
			fmt.Fprintf(os.Stderr, reuseFormat, reuse)
			return reuse, nil
		}
	}
	slotNum, persisted, err := a.allocateSlot(workspace)
	if err != nil {
		return 0, fmt.Errorf("failed to allocate slot: %w", err)
	}
	if persisted {
		a.persistent = true
		fmt.Fprintf(os.Stderr, "Reusing stopped container marked persistent on slot %d\n", slotNum)
		return slotNum, nil
	}
	fmt.Fprintf(os.Stderr, "Auto-allocated slot %d\n", slotNum)
	warnNamedSessionFork(workspace, a.sessionName(), slotNum, a.cfg.Container)
	return slotNum, nil
}

// allocateSlot auto-allocates a slot for the workspace. With no
// [container] persistent in config it prefers a stopped container marked
// persistent (persisted=true); an explicit value wins, as on resume.
func (a *App) allocateSlot(workspace string) (slot int, persisted bool, err error) {
	if a.cfg.Container.Persistent == nil && !a.cfg.Container.IsDeleteProtectionEnabled() {
		return session.AllocateSlotPreferPersisted(workspace, a.sessionName(), session.MaxSlots)
	}
	slot, err = session.AllocateSlot(workspace, a.sessionName(), session.MaxSlots)
	return slot, false, err
}

// inheritPersistedContainer makes the launch persistent when config does not
// set [container] persistent and containerName is marked persistent (by
// `coi persist` or a persistent launch), so the launch restarts the container
// instead of deleting it as a leftover. A mark that cannot be read stops the
// launch: treating it as unmarked would delete a kept container.
func (a *App) inheritPersistedContainer(containerName string) error {
	if a.persistent || a.cfg.Container.Persistent != nil {
		return nil
	}
	persistent, err := container.IsPersistent(context.Background(), containerName)
	if err != nil {
		return err
	}
	if !persistent {
		return nil
	}
	a.persistent = true
	fmt.Fprintf(os.Stderr, "Inherited persistent mode from container %s\n", containerName)
	return nil
}

// resumePersistence decides a resumed session's persistence: an explicitly
// configured [container] persistent (non-nil pointer — the embedded default
// leaves it unset) wins so users can convert a session's mode;
// delete_protection implies persistent when persistent is unset; otherwise
// the session metadata (how the session was actually created) is inherited.
func resumePersistence(cfg config.ContainerConfig, metadataPersistent bool) bool {
	if cfg.Persistent != nil {
		return *cfg.Persistent
	}
	if cfg.IsDeleteProtectionEnabled() {
		return true
	}
	return metadataPersistent
}

// resumePersistenceNotice is the line a resume prints about its persistence:
// the override when config changed the session's saved mode, the inherit
// line only when the persistence came from the session, else none.
func resumePersistenceNotice(persistent, metadataPersistent bool) string {
	switch {
	case persistent != metadataPersistent:
		return fmt.Sprintf("Config [container] persistent = %v overrides the session's saved mode", persistent)
	case persistent:
		return "Inherited persistent mode from session"
	default:
		return ""
	}
}

// runToolPhase executes the AI coding tool (via tmux or direct mode) and
// normalises expected exit conditions (SIGINT, container shutdown) to nil.
func (a *App) runToolPhase(s *shellState) session.Phase {
	return session.PhaseFunc{
		PhaseName: "run-tool",
		RunFn: func(ctx context.Context) (session.Teardown, error) {
			// Resolve the env once, before the report: env_commands run here, so
			// the report names what was actually minted, and the tool gets the
			// same env.
			containerEnv, userPtr, envSources, err := a.buildContainerEnv(s.result)
			if err != nil {
				return nil, err
			}
			useResumeFlag := (s.resumeID != "") && a.persistent
			restoreOnly := (s.resumeID != "") && !a.persistent

			// In tmux mode the session is prepared first: an existing one is
			// found (the tool in it keeps its env), or a new one is created,
			// starting the tool. So the report says exactly what this launch
			// did, before anything is visible, and a failed pre-launch step
			// fails the launch before a report claims a start. The report goes
			// before the "Starting session..." block so that block stays right
			// above the tool's output.
			launch := session.ToolStarted
			var tl *tmuxLaunch
			var dl *directLaunch
			if !s.useTmux {
				// Direct mode: the pre-launch steps run now too, so their
				// failure stops the launch before the report claims a start.
				if dl, err = a.prepareDirect(s.result, containerEnv, userPtr, s.sessionID, useResumeFlag, restoreOnly, s.sessionsDir, s.resumeID, s.toolInstance); err != nil {
					return nil, err
				}
			} else {
				if tl, err = a.prepareTmux(s.result, containerEnv, userPtr, s.sessionID, useResumeFlag, restoreOnly, !background, s.sessionsDir, s.resumeID, s.toolInstance); err != nil {
					return nil, err
				}
				if tl.existing {
					launch = session.ToolAttached
					if background {
						launch = session.ToolSentToPane
					}
				}
			}
			if g := s.result.Grants; g != nil {
				report, err := grantsReport(g.WithEnv(envSources, launch), grantsJSON)
				if err != nil {
					return nil, err
				}
				fmt.Fprintf(os.Stderr, "\n%s", report)
			}
			fmt.Fprintf(os.Stderr, "\nStarting session...\n")
			fmt.Fprintf(os.Stderr, "Session ID: %s\n", s.sessionID)
			fmt.Fprintf(os.Stderr, "Container: %s\n", s.result.ContainerName)
			fmt.Fprintf(os.Stderr, "Workspace: %s\n", s.absWorkspace)

			var runErr error
			if s.useTmux {
				if background {
					fmt.Fprintf(os.Stderr, "Mode: Background (tmux)\n")
				} else {
					fmt.Fprintf(os.Stderr, "Mode: Interactive (tmux)\n")
				}
				if restoreOnly {
					fmt.Fprintf(os.Stderr, "Resume mode: Restored conversation (auto-detect)\n")
				} else if useResumeFlag {
					fmt.Fprintf(os.Stderr, "Resume mode: Persistent session\n")
				}
				fmt.Fprintf(os.Stderr, "\n")
				runErr = a.enterTmux(s.result, tl, background)
			} else {
				fmt.Fprintf(os.Stderr, "Mode: Direct (no tmux)\n")
				if restoreOnly {
					fmt.Fprintf(os.Stderr, "Resume mode: Restored conversation (auto-detect)\n")
				} else if useResumeFlag {
					fmt.Fprintf(os.Stderr, "Resume mode: Persistent session\n")
				}
				fmt.Fprintf(os.Stderr, "\n")
				runErr = runDirect(s.result, dl)
			}
			s.restartAtMaxDuration = stoppedForRestart(ctx, s)

			// Normalise expected exit conditions so the pipeline doesn't log
			// a spurious error and the teardown (cleanup) still runs.
			if runErr != nil {
				errStr := runErr.Error()
				if errStr == "exit status 130" {
					return nil, nil
				}
				if strings.Contains(errStr, "Failed to retrieve PID") ||
					strings.Contains(errStr, "server exited") ||
					strings.Contains(errStr, "connection reset") ||
					errStr == "exit status 1" {
					return nil, nil
				}
			}
			return nil, runErr
		},
	}
}

// grantsReport is the startup grants report: the text block, or with asJSON
// one JSON line.
func grantsReport(g *session.Grants, asJSON bool) (string, error) {
	if !asJSON {
		return g.Render(), nil
	}
	b, err := g.JSON()
	if err != nil {
		return "", fmt.Errorf("grants report: %w", err)
	}
	return string(b) + "\n", nil
}

// checkShellAlias fails on the conflict registerShellAlias would hit, before
// Setup creates a container that the conflict would leave behind.
func checkShellAlias(name, absWorkspace string) error {
	if name == "" {
		return nil
	}
	if reg, err := alias.Load(); err == nil {
		if err := reg.CheckWorkspace(name, absWorkspace); err != nil {
			return fmt.Errorf("alias conflict: %w", err)
		}
	}
	return nil
}

// registerShellAlias saves the [container] alias, if any, into the alias
// registry with the profile this launch chose by --profile, the alias or a
// resume. A profile that came only from [defaults] profile is not saved, so the
// entry keeps its earlier profile and a later change of the default applies.
func (a *App) registerShellAlias(absWorkspace string) error {
	effectiveAlias := a.cfg.Container.Alias
	if effectiveAlias == "" {
		return nil
	}
	if reg, err := alias.Load(); err == nil {
		if a.profileFromDefault {
			err = reg.RegisterWorkspace(effectiveAlias, absWorkspace)
		} else {
			err = reg.Register(effectiveAlias, absWorkspace, a.profile)
		}
		if err != nil {
			return fmt.Errorf("alias conflict: %w", err)
		}
		if err := reg.Save(); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Failed to save alias registry: %v\n", err)
		}
	}
	return nil
}

// resolveResumeAndProfile resolves the session to resume (empty for a new
// session) and its metadata (nil if none), and applies exactly one profile:
// explicit --profile > alias-saved profile > the resumed session's profile >
// [defaults] profile. The explicit and alias profiles were applied earlier and
// set a.profile; ApplyProfile merges additively, so applying a second profile
// on top would stack the two. It also puts back the configured tool's saved
// config dir of the resumed session when a save was interrupted mid-swap.
func (a *App) resolveResumeAndProfile(cmd *cobra.Command, sessionsDir, absWorkspace string) (string, *session.SessionMetadata, error) {
	resumeID, warning := pickResumeID(a.resume, a.continueSession)

	defaultProfile, err := a.defaultProfileFallbackName(cmd)
	if err != nil {
		return "", nil, err
	}

	resumeFlagSet := cmd.Flags().Changed("resume") || cmd.Flags().Changed("continue")
	if resumeFlagSet && (resumeID == "" || resumeID == "auto") {
		// The default profile may carry [container] session_name, which keys
		// which saved sessions auto-resume can see (#607).
		sessionName := a.sessionName()
		if defaultProfile != "" {
			if p := a.cfg.GetProfile(defaultProfile); p != nil && p.Container.SessionName != "" {
				sessionName = p.Container.SessionName
			}
		}
		resumeID, err = session.GetLatestSessionForWorkspace(sessionsDir, absWorkspace, sessionName)
		if err != nil {
			return "", nil, fmt.Errorf("no previous session to resume for this workspace: %w", err)
		}
		fmt.Fprintf(os.Stderr, "Auto-detected session: %s\n", resumeID)
	} else if resumeID != "" {
		if !session.SessionExists(sessionsDir, resumeID) {
			return "", nil, fmt.Errorf("session '%s' not found - check available sessions with: coi list --all", resumeID)
		}
		if warning != "" {
			fmt.Fprintln(os.Stderr, warning)
		}
		fmt.Fprintf(os.Stderr, "Resuming session: %s\n", resumeID)
	}

	var metadata *session.SessionMetadata
	if resumeID != "" {
		if t, err := getConfiguredTool(a.cfg); err == nil {
			if err := session.RecoverSavedSession(sessionsDir, resumeID, t); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Could not recover saved session data: %v\n", err)
			}
		}
		if m, err := session.LoadSessionMetadata(filepath.Join(sessionsDir, resumeID, "metadata.json")); err == nil {
			metadata = m
		}
	}

	if a.profile == "" && !cmd.Flags().Changed("profile") && metadata != nil && metadata.ProfileName != "" {
		a.profile = metadata.ProfileName
		a.profileFromDefault = metadata.ProfileFromDefault
		a.profileFromResume = true
		if err := a.cfg.ApplyProfile(a.profile); err != nil {
			return "", nil, fmt.Errorf("failed to apply saved profile '%s': %w", a.profile, err)
		}
		container.Configure(a.cfg.Incus.Project, a.cfg.Incus.CodeUser, a.cfg.Incus.CodeUID)
		fmt.Fprintf(os.Stderr, "Inherited profile '%s' from session\n", a.profile)
	} else if applied, err := a.applyDefaultProfileFallback(cmd); err != nil {
		return "", nil, err
	} else if applied {
		// The profile may set [container] persistent; on resume the caller's
		// metadata reconciliation still overrides via resumePersistence.
		a.persistent = a.cfg.Container.IsPersistentEnabled()
	}
	return resumeID, metadata, nil
}

// pickResumeID merges --resume and --continue (its alias) into one session ID
// ("auto" to auto-detect) and returns a warning when they conflict: a session
// ID wins over a bare flag (auto), and --resume wins over --continue.
func pickResumeID(resume, continueSession string) (string, string) {
	if resume == "" || continueSession == "" || resume == continueSession {
		if resume != "" {
			return resume, ""
		}
		return continueSession, ""
	}
	if resume == "auto" {
		return continueSession, fmt.Sprintf("Warning: resuming session %s from --continue; ignoring bare --resume", continueSession)
	}
	ignored := "--continue=" + continueSession
	if continueSession == "auto" {
		ignored = "bare --continue"
	}
	return resume, fmt.Sprintf("Warning: resuming session %s from --resume; ignoring %s", resume, ignored)
}
