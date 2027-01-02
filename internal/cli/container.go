package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/policyaudit"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// containerCmd is the parent command for all container operations
var containerCmd = &cobra.Command{
	Use:   "container",
	Short: "Manage Incus containers",
	Long:  `Low-level container operations for launching, stopping, executing commands, and managing containers.`,
}

// containerLaunchCmd launches a new container from an image
var containerLaunchCmd = &cobra.Command{
	Use:   "launch <image> <name>",
	Short: "Launch a new container from an image",
	Args:  usageArgs(cobra.ExactArgs(2)),
	RunE: func(cmd *cobra.Command, args []string) error {
		image := args[0]
		name := args[1]

		// The [defaults] profile, as `coi shell` applies it: it can set the
		// network mode isolation uses below, and the Incus project, so it must
		// be in effect before the container is touched.
		if err := app.applyDefaultProfileForOps(cmd); err != nil {
			return err
		}

		ephemeral, _ := cmd.Flags().GetBool("ephemeral")
		pool, _ := cmd.Flags().GetString("storage")

		if err := container.ValidateStoragePool(pool); err != nil {
			return err
		}
		// Before any Incus call: a bad cap must not create an instance.
		if app.cfg != nil {
			if err := session.ValidateEgressRate(session.EgressRate(&app.cfg.Limits).Rate); err != nil {
				return err
			}
		}

		// Honor [container] docker / [security] reduce_kernel_surface from the
		// loaded config (app.cfg is populated by PersistentPreRunE), so `coi
		// container launch` doesn't silently give a hardened setup the full
		// Docker/nesting surface.
		policy := app.hardeningPolicy()
		warnDockerHardeningConflict(app.cfg)
		mgr := container.NewManager(name)
		mgr.StartRetry = addressStartRetry(cmd.Context())
		// The manager records the two facts the delete below needs, always
		// about the last creation: mgr.InitSucceeded is set when `incus init`
		// created the instance, and mgr.PreStartDone when that creation's
		// checks and this hook cleared, so a later failure is the container's
		// own start, not a refused setup. An ephemeral start that recreates
		// the container resets both, so the delete judges the container that
		// exists now, not the first creation.
		preStart := func() error {
			return app.enableNICSecurityBeforeBoot(name)
		}
		if err := mgr.LaunchWithPreStartPolicy(image, ephemeral, pool, preStart, policy); err != nil {
			// Delete only an instance this call created: mgr.InitSucceeded is
			// set when `incus init` succeeded. `incus init` is the creation —
			// a name anyone else already took fails it with "already exists",
			// so that container is left alone, running or not, and the launch
			// never consults `incus list` to decide. A step after init that
			// refused before the container started — the kernel-surface or
			// privilege check inside the launch, or the NIC setup in preStart
			// — leaves a stopped corpse a later start would boot uncapped or
			// unhardened, so it is deleted, as `coi run` and `coi shell` do. A
			// failed start (mgr.PreStartDone) keeps the container for the
			// caller to retry.
			if mgr.InitSucceeded && !mgr.PreStartDone {
				if delErr := mgr.Delete(true); delErr != nil {
					return fmt.Errorf("failed to launch container: %w (and the created instance could not be deleted: %v)", err, delErr)
				}
			}
			return fmt.Errorf("failed to launch container: %w", err)
		}

		// Launch starts the container, so it gets the same isolation as a start
		// (see isolateStartedContainer); without it the container ran with no
		// firewall at all, whatever network.mode said. The launch started the
		// container, so the address wait may restart it.
		if err := app.isolateStartedContainer(cmd, name, true); err != nil {
			return stopUnisolated(name, err)
		}

		fmt.Fprintf(os.Stderr, "Container %s launched from %s\n", name, image)
		return nil
	},
}

// startWithAddressRetry is session.StartWithAddressRetry; tests replace it.
var startWithAddressRetry = session.StartWithAddressRetry

// ensureContainerAddress is session.EnsureContainerAddress; tests replace it.
var ensureContainerAddress = session.EnsureContainerAddress

// addressStartRetry returns the Manager.StartRetry wrapper for a launch: the
// session address retry on this ctx, logging each attempt to stderr. It reads
// the seam at call time so tests can replace it.
func addressStartRetry(ctx context.Context) func(string, func(string) error) error {
	return func(name string, start func(string) error) error {
		return startWithAddressRetry(ctx, name, start, func(m string) { fmt.Fprintln(os.Stderr, m) })
	}
}

// containerStartCmd starts a stopped container
var containerStartCmd = &cobra.Command{
	Use:   "start <name>",
	Short: "Start a stopped container",
	Long: `Start a stopped container.

A frozen (paused) coi container resumes only under its network policy, the
way 'coi unfreeze' does: an intact policy is kept as it is, a torn-down one
is rebuilt around the resume, and a container whose policy cannot be
verified or enforced stays frozen and coi exits with an error. The same goes
for its [security] secret_paths files: their masks are set again first. A coi
container whose status Incus cannot report is not started either: it may be
frozen, and nothing about it can be verified. A stopped container is started
only under the kernel-surface policy: a coi container's own keys are converged
to it, and a container an attached Incus profile leaves with a wider surface
than the policy allows is refused, unchanged.`,
	Args: usageArgs(cobra.ExactArgs(1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		// See containerLaunchCmd: the [defaults] profile before anything else.
		if err := app.applyDefaultProfileForOps(cmd); err != nil {
			return err
		}

		if err := session.RefuseMovedMountSources(name, session.MountSourcesRemedy(name, true)); err != nil {
			return err
		}

		// #691: proactively apply the #683 shift→raw.idmap decision before
		// starting, deriving the statfs-sweep sources from the container's own
		// disk devices (this command has no session context). On OrbStack ≥2.2.2
		// a shift=true mount succeeds-but-unwritable, so the reactive fallback
		// below never fires; this heals a pre-#689 container up front. No-op
		// unless the container still carries a shift=true disk device.
		disableShift := false
		if app.cfg != nil {
			disableShift = app.cfg.Incus.DisableShift
		}
		status, listed, statusErr := container.ListedStatus(name)
		if statusErr != nil && isCoiContainerName(name) {
			// A coi container whose status cannot be read may be frozen, and
			// `incus start` would resume it before any policy gate could run:
			// refuse before touching anything, in every mode.
			return fmt.Errorf("failed to read the status of container %s: %w", name, statusErr)
		}
		stopped := listed && container.StatusIsStopped(status)
		// Fail closed before the container boots: with a kernel-surface policy
		// in effect, a stopped container is converged to it and a profile that
		// defeats it is refused, the same rule the launch and restart paths
		// apply. A refused start leaves the container stopped and unchanged.
		if err := app.enforceKernelSurfaceBeforeStart(name, listed, stopped, statusErr); err != nil {
			return err
		}
		running := statusErr != nil || listed && container.StatusIsRunning(status)
		session.ResolveStartUIDMapping(name, running, disableShift, func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		})

		if err := app.reconcileNICBeforeStart(name, listed, stopped, statusErr); err != nil {
			return err
		}

		var startedAt time.Time
		if listed && container.StatusIsFrozen(status) {
			// incus start unfreezes a frozen container, so the policy gate
			// must run before it: a container whose policy cannot be verified
			// or rebuilt stays frozen, the same rule as `coi unfreeze`.
			if err := app.resumeFrozenContainer(cmd, name); err != nil {
				return fmt.Errorf("failed to start container: %w", err)
			}
		} else {
			// Recover from the #678 idmapped-mount start failure here too,
			// rather than handing back a raw Incus error the user can't act
			// on (#685). The isolation fallback is deliberately not used: this
			// command runs against an arbitrary container, and it must not
			// unset security.idmap.isolated on someone's container as a side
			// effect of a failed start.
			startedAt = time.Now()
			if err := startWithAddressRetry(cmd.Context(), name, container.StartWithIdmapFallback, func(m string) { fmt.Fprintln(os.Stderr, m) }); err != nil {
				return fmt.Errorf("failed to start container: %w", err)
			}

			// A stop removes the container's firewall rules (they are keyed by
			// an IP and a veth that the next start replaces), so a bare start
			// must put them back, as `coi shell` and `coi run` do. Fail
			// closed: a coi container that cannot be isolated is stopped
			// rather than left running unfiltered. Only a container this
			// command started from a stopped state may be restarted by the
			// address wait; one that was already running must not be.
			if err := app.isolateStartedContainer(cmd, name, stopped); err != nil {
				return stopUnisolated(name, err)
			}
		}
		if isCoiContainerName(name) {
			if err := container.ClearStateReason(cmd.Context(), name); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to clear the stop reason: %v\n", err)
			}
			if stopped && app.cfg != nil {
				if err := startSecretMaskSupervisor(app, name, startedAt); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: secret_paths files the host replaces are not hidden again: %v\n", err)
				}
			}
		}

		fmt.Fprintf(os.Stderr, "Container %s started\n", name)
		return nil
	},
}

// isolateStartedContainer applies the configured network isolation to a coi
// container that `coi container start` or `coi container launch` just started,
// the way `coi shell` does: the [defaults] profile's network config, a boot
// block first (non-open modes), a wait until the guest is ready (setup execs
// into it), the address wait (a container this command started gets a DHCP
// renewal and one restart if it never gets an address; mayRestart says
// whether it may), then SetupForContainer for every mode, which also lifts
// the boot block and, in open mode, re-adds the accept rule a stop removed.
// Containers outside coi's naming scheme are left alone: these commands can
// start any Incus container, and firewalling someone else's would be a surprise.
func (a *App) isolateStartedContainer(cmd *cobra.Command, name string, mayRestart bool) error {
	if a.cfg == nil || !isCoiContainerName(name) {
		return nil
	}
	// no-op if the caller already applied it
	if err := a.applyDefaultProfileForOps(cmd); err != nil {
		return err
	}
	if err := preStartIsolation(a, cmd, name, a.cfg, false); err != nil {
		return err
	}
	if err := waitForStartedAddress(cmd, name, a.cfg, mayRestart); err != nil {
		return err
	}
	if err := setupStartedNetwork(cmd, name, a.cfg); err != nil {
		return err
	}
	// Record the applied policy as the container's saved policy: `coi unfreeze`
	// rebuilds from it. Failing to write it must not stop a container whose
	// policy is applied (a full disk is a normal cause) — warn instead.
	if err := writeSavedPolicy(a.cfg, name); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not save the container's network policy for coi unfreeze: %v\n", err)
	}
	return nil
}

// waitForStartedAddress waits until the guest is ready, then until it has an
// address. mayRestart allows one restart, which installs the boot block again
// before the container runs.
func waitForStartedAddress(cmd *cobra.Command, name string, cfg *config.Config, mayRestart bool) error {
	ctx := cmd.Context()
	netCfg := cfg.Network
	if err := session.WaitForReady(ctx, container.NewManager(name), 30, func(string) {}); err != nil {
		return err
	}
	// cmd.Context() is not signal-aware here, so Ctrl+C would kill coi mid-
	// restart and leave the container running with no boot block on its new
	// veth. A signal-aware ctx makes the wait, the renewal and the restart
	// stoppable; the stop-on-cancel inside keeps the container from surviving
	// the interrupt unblocked. stop() must run before SetupForContainer, not
	// at return: a NotifyContext still installed would swallow the next
	// Ctrl+C for as long as the network setup runs, with nobody watching.
	actx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	waitErr := ensureContainerAddress(actx, name, session.AddressWaitOptions{
		Network:    &netCfg,
		MayRestart: mayRestart,
		Isolate: func() error {
			if netCfg.Mode == "" || netCfg.Mode.IsOpen() {
				return nil
			}
			return installBootBlock(name, netCfg.Mode)
		},
		ReadyTimeout: 30,
		Logger:       func(m string) { fmt.Fprintln(os.Stderr, m) },
	})
	// A signal that lands while the wait is finishing can leave it returning
	// nil with actx already cancelled: read the cancellation here, before
	// stop() cancels actx itself and the two become indistinguishable.
	if waitErr == nil {
		waitErr = actx.Err()
	}
	stop()
	return waitErr
}

// networkPolicyNeeded reports whether cfg's mode must not run without its
// host rules enforced: every mode except open and learn without the metadata
// block, which (when nft is usable) are still rebuilt after a teardown —
// their accept and learn rules are what a DROP-forward host needs — but
// which cannot be enforced without nft and do not need it to run.
func networkPolicyNeeded(cfg *config.NetworkConfig) bool {
	return !cfg.Mode.IsOpen() || config.BoolVal(cfg.BlockMetadataEndpoint)
}

// applyBootIsolation is the boot-block step of preStartIsolation. A package
// var so tests can observe and stub it (the real one resolves the container's
// host-side veth, which a unit-test host does not have).
var applyBootIsolation = network.ApplyBootIsolation

// installBootBlock puts the boot block on a container about to run or
// restart, naming the mode in the error.
func installBootBlock(name string, mode config.NetworkMode) error {
	if err := applyBootIsolation(name, mode); err != nil {
		return fmt.Errorf("boot network block failed in %s mode: %w", mode, err)
	}
	return nil
}

// preStartIsolation installs what must be in place before a coi container
// runs: the domain approvals, and the boot block — in the enforcing modes
// always, and in open or learn mode only on a resume (resume=true, where a
// torn-down policy must not even let the metadata endpoint through before
// setup), plus the bridge trusted-zone rules in the enforcing modes. Every
// step is host-side (keyed by the veth, which a frozen container still has),
// so it also runs while the container is frozen, before a resume. Idempotent.
// Package vars so tests can observe and stub the steps.
var preStartIsolation = func(a *App, cmd *cobra.Command, name string, cfg *config.Config, resume bool) error {
	netCfg := cfg.Network
	unapprovedDomains := a.gateNetworkDomains(cfg)
	policyaudit.WriteOrWarn(stderrLogFn, name, session.DomainsDecisions(unapprovedDomains)...)
	block := netCfg.Mode != "" && (!netCfg.Mode.IsOpen() || (resume && config.BoolVal(netCfg.BlockMetadataEndpoint)))
	if block {
		if err := installBootBlock(name, netCfg.Mode); err != nil {
			return err
		}
		if !netCfg.Mode.IsOpen() {
			network.EnsureContainerBridgeInTrustedZone(name, stderrLogFn)
		}
	}
	return nil
}

// applyStartedIsolation installs the container's full network policy on a
// resumed coi container: a wait until the guest is ready (setup execs into
// it), then setupStartedNetwork. It has no address wait: that can restart the
// container, which would lose the processes the freeze kept.
var applyStartedIsolation = func(cmd *cobra.Command, name string, cfg *config.Config) error {
	if err := session.WaitForReady(cmd.Context(), container.NewManager(name), 30, func(string) {}); err != nil {
		return err
	}
	return setupStartedNetwork(cmd, name, cfg)
}

// setupStartedNetwork runs SetupForContainer on a ready container. It also
// lifts the boot block installed by preStartIsolation and, in open mode,
// re-adds the accept rule a stop removed.
func setupStartedNetwork(cmd *cobra.Command, name string, cfg *config.Config) error {
	ctx := cmd.Context()
	netCfg := cfg.Network
	nm := network.NewManager(&netCfg, logger.NewDiscard())
	if err := nm.SetupForContainer(ctx, name); err != nil {
		return fmt.Errorf("failed to setup network isolation: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Network isolation applied: %s\n", netCfg.Mode)
	for _, w := range network.EntryWarnings(&netCfg) {
		fmt.Fprintln(os.Stderr, w)
	}
	for _, w := range nm.ResolvedHostWarnings() {
		fmt.Fprintln(os.Stderr, w)
	}
	return nil
}

// enableNICSecurityBeforeBoot sets the eth0 anti-spoofing keys on a coi
// container `coi container launch` created, before its first boot, as `coi
// shell` does: restricted/allowlist fail closed without them, open mode warns.
// The egress cap is applied to any instance name, not only coi ones.
func (a *App) enableNICSecurityBeforeBoot(name string) error {
	if a.cfg == nil {
		return nil
	}
	// The anti-spoofing keys are coi-container only; the egress cap below is
	// not: it applies to every instance name.
	rate := session.EgressRate(&a.cfg.Limits)
	if !isCoiContainerName(name) && rate.Rate == "" {
		return nil
	}
	if isCoiContainerName(name) {
		if err := session.EnableNICSecurity(name, a.cfg.Network.Mode, func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		}); err != nil {
			return err
		}
	}
	// The configured egress cap, fatal in every network mode.
	return session.CapNewInstanceEgress(name, rate)
}

// enforceKernelSurfaceBeforeStart is `coi container start`'s kernel-surface
// gate, run before the container boots and before any other change to it. It
// is the same rule the launch and restart paths already apply, adapted to a
// command that starts an arbitrary container:
//
//   - the default (docker-on) policy has nothing to enforce, so it is free;
//   - a container whose state Incus will not report, or that is not in this
//     server's list, cannot be shown to be stopped, so it is refused — the
//     same fail-closed rule reconcileNICBeforeStart applies to a configured
//     egress cap. The refusal keeps the state read's own cause and exit code
//     (Incus down exits 3, a missing local container 4); a remote-qualified
//     name is refused as one no local check can reach;
//   - a stopped Coi container is converged to the policy the way `coi shell`
//     and `coi run` do (ReconcileKernelSurfacePolicy): one created under a
//     different policy carries stale instance-local keys a policy change must
//     rewrite before boot, and a rewrite is announced, never silent. The
//     convergence verifies the EFFECTIVE config after writing; when that
//     refuses — a profile supplies a value no instance-local write can
//     override — the values read before the write are restored, so a refused
//     start leaves the container as it was found;
//   - a stopped non-Coi container is never written to: only a key a profile
//     supplies is refused, because the container's own config is its owner's,
//     not Coi's policy to enforce.
//
// A running container is already up and a frozen one is gated by
// resumeFrozenContainer, so neither is checked here. listed, stopped and
// statusErr are the caller's read of the container's state.
func (a *App) enforceKernelSurfaceBeforeStart(name string, listed, stopped bool, statusErr error) error {
	policy := a.hardeningPolicy()
	if policy.DockerEnabled() {
		return nil
	}
	if statusErr != nil {
		return fmt.Errorf("cannot start container %s: its state cannot be read (%w), so its kernel-surface policy cannot be verified before boot; refusing to start it unchecked", name, statusErr)
	}
	if !listed {
		if strings.Contains(name, ":") {
			return fmt.Errorf("cannot start container %s: it is a remote-qualified name, not a local instance `incus list` finds, so its kernel-surface policy cannot be verified before boot; refusing to start it unchecked", name)
		}
		return container.SentinelError(container.ErrContainerNotFound, fmt.Sprintf(
			"cannot start container %s: it is not a local instance `incus list` finds, so its kernel-surface policy cannot be verified before boot; refusing to start it unchecked", name))
	}
	if !stopped {
		return nil
	}
	if isCoiContainerName(name) {
		// Convergence writes before it verifies, so keep the current values:
		// when the verify step refuses — a profile supplies a value the
		// instance-local writes cannot override — the write is undone and the
		// container is left as it was found.
		current, err := container.ReadKernelSurfaceConfig(name)
		if err != nil {
			return err
		}
		changed, err := container.ReconcileKernelSurfacePolicy(name, policy)
		if err != nil {
			if !changed {
				return err
			}
			if restoreErr := container.RestoreKernelSurfaceConfig(name, current); restoreErr != nil {
				return fmt.Errorf("%w (and the container's original kernel-surface settings could not be restored: %v)", err, restoreErr)
			}
			return err
		}
		if changed {
			// Never silent: the rewrite also reset any manual `incus config
			// set` hardening back to the policy (mirrors the restart paths).
			fmt.Fprintln(os.Stderr, container.KernelSurfaceReconcileNotice)
		}
		return nil
	}
	return container.KernelSurfaceProfileDefeats(name, policy)
}

// reconcileNICBeforeStart prepares eth0 of a container before `coi
// container start` boots it. A stopped one gets the configured egress cap (any
// network mode) and, in restricted/allowlist mode, the anti-spoofing keys it
// lacks; failing to set either refuses the start. Only a stopped container is
// changed: setting a NIC key re-plugs a live one's eth0. A listed container in
// any other state (frozen: Incus turns the start into an unfreeze) is refused
// when it lacks the keys or carries a different cap. listed, stopped and
// statusErr are the caller's read of the container's state.
func (a *App) reconcileNICBeforeStart(name string, listed, stopped bool, statusErr error) error {
	if a.cfg == nil {
		return nil
	}
	rate := session.EgressRate(&a.cfg.Limits)
	// The anti-spoofing keys are coi-container only; the egress cap is not: a
	// configured cap applies to every instance name, and with none configured
	// the cap coi set on one is lifted whatever its name. A cap coi did not set
	// is left alone.
	coiName := isCoiContainerName(name)
	secRequired := coiName && session.NICSecurityRequired(a.cfg.Network.Mode)
	if err := session.ValidateEgressRate(rate.Rate); err != nil {
		return err
	}
	if statusErr != nil {
		// Without a readable state the cap cannot be reconciled: refuse when
		// one is configured (or the keys are required), as before otherwise.
		if secRequired || rate.Rate != "" {
			return statusErr
		}
		return nil
	}
	if !listed {
		// `incus list ^<name>$` never matches a remote-qualified name and a
		// missing instance is not listed: with a cap configured neither may
		// be started, as the cap could not be applied or verified.
		if rate.Rate != "" {
			return fmt.Errorf("limits.network.egress is configured (%s) but %s is not a local instance `incus list` finds (remote-qualified or missing), so the cap cannot be applied; refusing to start it uncapped", rate.Rate, name)
		}
		return nil
	}
	if !stopped {
		if secRequired {
			if err := session.RefuseMissingNICSecurity(name, a.cfg.Network.Mode, session.ContainerStartNICSecurityRemedy(name)); err != nil {
				return err
			}
		}
		return session.RefuseNICEgressLimitMismatch(name, rate, session.ContainerStartEgressRemedy(name))
	}
	if secRequired {
		if err := session.ReconcileNICSecurity(name, a.cfg.Network.Mode, func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		}); err != nil {
			return err
		}
	}
	return session.ApplyNICEgressLimit(name, rate)
}

// isCoiContainerName reports whether name follows coi's container naming.
func isCoiContainerName(name string) bool {
	return strings.HasPrefix(name, session.GetContainerPrefix())
}

// stopUnisolated stops a container whose network isolation could not be
// applied, so it never keeps running unfiltered, removes whatever part of the
// isolation did get installed (it is keyed by an IP the stopped container no
// longer reports), and returns the error to report. A container an isolation
// step already stopped or removed (a fail-closed boot block, an ephemeral
// stop) is not stopped again; its firewall is cleaned either way.
func stopUnisolated(name string, isolateErr error) error {
	containerIP, _ := network.GetContainerIPFast(name)
	if stopped, err := container.ContainerStopped(name); !stopped || err != nil {
		if stopErr := container.NewManager(name).Stop(true); stopErr != nil {
			return fmt.Errorf("failed to apply network isolation (%w), and failed to stop the container: %w", isolateErr, stopErr)
		}
	}
	cleanupContainerFirewall(name, containerIP)
	return fmt.Errorf("failed to apply network isolation, container stopped: %w", isolateErr)
}

// containerStopCmd stops a running container
var containerStopCmd = &cobra.Command{
	Use:   "stop <name>",
	Short: "Stop a running container",
	Args:  usageArgs(cobra.ExactArgs(1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		force, _ := cmd.Flags().GetBool("force")

		mgr := container.NewManager(name)

		// Read the IP while the container still has one: its firewall rules are keyed by it, and
		// a stopped container reports none, so a later `coi container delete` (or anything else)
		// could no longer find them. They leaked on every stop of a background session
		// (`coi shell --background` never runs the session teardown). Removing them here is
		// safe: `coi shell`, `coi run` and `coi container start` all re-apply the rules for the
		// IP the container gets on its next start.
		// Only coi containers carry coi rules; skip the IP lookup (up to 3s
		// without a lease) for anything else.
		coiContainer := isCoiContainerName(name)
		var containerIP string
		if coiContainer && network.NftAvailable() {
			containerIP, _ = network.GetContainerIPFast(name)
		}

		if err := mgr.Stop(force); err != nil {
			return fmt.Errorf("failed to stop container: %w", err)
		}

		if coiContainer {
			cleanupContainerFirewall(name, containerIP)
			recordUserStop(cmd.Context(), name, "")
		}

		fmt.Fprintf(os.Stderr, "Container %s stopped\n", name)
		return nil
	},
}

// recordUserStop records "user" as the stop reason of name. A container
// Incus deleted on the stop (ephemeral) is not an error.
func recordUserStop(ctx context.Context, name, indent string) {
	err := container.SetStateReason(ctx, name, container.StateReasonUser)
	if err != nil && !container.IsNotFoundErr(err) {
		fmt.Fprintf(os.Stderr, "%sWarning: Failed to record the stop reason: %v\n", indent, err)
	}
}

// containerDeleteCmd deletes a container
var containerDeleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete a container",
	Args:  usageArgs(cobra.ExactArgs(1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		force, _ := cmd.Flags().GetBool("force")

		mgr := container.NewManager(name)

		if container.DeleteProtected(cmd.Context(), name) {
			return errors.New(container.DeleteProtectedRefusal(name))
		}

		// Get container IP BEFORE deleting (needed for nft cleanup)
		_, containerIP, _ := stateAndFirewallIP(mgr)

		// Clean up ALL host-side firewall artefacts BEFORE deleting the
		// container: the IP-keyed rule bundle + sets, the monitoring LOG rules,
		// and the NAME-keyed coi6-<name> IPv6 block. Using the shared helper
		// (same one kill/shutdown use) closes #696 item 5 — the old inline
		// RemoveRules() left the LOG rules and the IPv6 block behind.
		cleanupContainerFirewall(name, containerIP)

		if err := mgr.Delete(force); err != nil {
			return fmt.Errorf("failed to delete container: %w", err)
		}

		fmt.Fprintf(os.Stderr, "Container %s deleted\n", name)
		return nil
	},
}

// containerExecCmd executes a command in a container
var containerExecCmd = &cobra.Command{
	Use:   "exec <name> -- <command>",
	Short: "Execute a command in a container",
	Long: `Execute a command inside a container with full context control.

Examples:
  # Run as root
  coi container exec my-container -- ls -la /

  # Run as specific user with env vars
  coi container exec my-container --user 1000 --env FOO=bar --cwd /workspace -- npm test

  # Pass API_TOKEN from coi's own environment (the value stays off every
  # command line)
  coi container exec my-container --env API_TOKEN -- ./deploy.sh

  # Allocate a PTY for interactive sessions (required for tmux, shells, etc.)
  coi container exec my-container -t -- bash

  # Capture output as JSON
  coi container exec my-container --capture -- echo "hello world"

The [exec] config section bounds the command: timeout stops a command that
runs long and exits 124 (not with --tty), and max_output caps what --capture
keeps per stream.`,
	Args: usageArgs(cobra.MinimumNArgs(2)),
	RunE: func(cmd *cobra.Command, args []string) error {
		containerName := args[0]
		commandArgs := args[1:] // Keep as separate arguments

		if len(commandArgs) == 0 {
			return &ExitCodeError{Code: 2, Message: "no command specified (use -- before command)"}
		}

		capture, _ := cmd.Flags().GetBool("capture")
		format, _ := cmd.Flags().GetString("format")
		tty, _ := cmd.Flags().GetBool("tty")
		mgr := container.NewManager(containerName)

		// Validate that --format requires --capture
		if cmd.Flags().Changed("format") && !capture {
			return &ExitCodeError{Code: 2, Message: "--format flag requires --capture flag"}
		}

		// Validate format value
		if format != "json" && format != "raw" {
			return &ExitCodeError{Code: 2, Message: fmt.Sprintf("invalid format '%s': must be 'json' or 'raw'", format)}
		}

		// Validate that --tty and --capture are mutually exclusive
		if tty && capture {
			return &ExitCodeError{Code: 2, Message: "--tty and --capture flags are mutually exclusive"}
		}

		// [exec] bounds the command: a time limit and a captured-output budget.
		// Validate the merged config here so --profile and COI_CONFIG values are
		// checked the way every other setting in effect is.
		execCfg := config.ExecConfig{}
		if app.cfg != nil {
			execCfg = app.cfg.Exec
		}
		timeout, err := execCfg.TimeoutDuration()
		if err != nil {
			return &config.ConfigError{Err: err}
		}
		if err := execCfg.Validate(); err != nil {
			return &config.ConfigError{Err: err}
		}
		maxOutput := config.IntVal(execCfg.MaxOutput)

		if capture {
			// For capture mode, use ExecArgsCaptureResult (no bash -c
			// wrapping, preserves whitespace)
			// Parse flags
			userFlag, _ := cmd.Flags().GetInt("user")
			groupFlag, _ := cmd.Flags().GetInt("group")
			envVars, _ := cmd.Flags().GetStringArray("env")
			cwd, _ := cmd.Flags().GetString("cwd")

			// Auto-detect workspace path if --cwd not explicitly set
			if !cmd.Flags().Changed("cwd") {
				cwd = mgr.GetWorkspacePath()
			}

			env := parseExecEnv(envVars)

			opts := container.ExecCommandOptions{
				Cwd:       cwd,
				Env:       env,
				Timeout:   timeout,
				MaxOutput: maxOutput,
			}

			if cmd.Flags().Changed("user") {
				opts.User = &userFlag
			}
			if cmd.Flags().Changed("group") {
				opts.Group = &groupFlag
			}

			captureResult, err := mgr.ExecArgsCaptureResult(commandArgs, opts)

			// Handle raw format - output stdout and exit with proper code
			if format == "raw" {
				fmt.Print(captureResult.Stdout) // No newline, preserve exact output
				// The truncation note goes out before the exit-code handling:
				// a truncated command that also fails must still say so.
				if maxOutput > 0 && captureResult.StdoutTotal > int64(maxOutput) {
					fmt.Fprintf(os.Stderr, "coi: stdout truncated to %d of %d bytes ([exec] max_output)\n",
						maxOutput, captureResult.StdoutTotal)
				}
				if err != nil {
					if errors.Is(err, container.ErrExecTimedOut) {
						return &ExitCodeError{Code: ExitExecTimeout, Message: "Command stopped: [exec] timeout reached"}
					}
					saw := strings.TrimSpace(captureResult.Stderr) != ""
					return &ExitCodeError{Code: execExitCode(containerName, err, &saw)}
				}
				return nil
			}

			// Handle JSON format (default)
			result := map[string]interface{}{
				"stdout":    captureResult.Stdout,
				"stderr":    captureResult.Stderr,
				"exit_code": captureExitCode(err),
				"error":     captureError(err),
			}
			if timeout > 0 {
				result["timed_out"] = errors.Is(err, container.ErrExecTimedOut)
			}
			if maxOutput > 0 {
				result["stdout_truncated"] = captureResult.StdoutTotal > int64(maxOutput)
				result["stderr_truncated"] = captureResult.StderrTotal > int64(maxOutput)
				result["stdout_total_bytes"] = captureResult.StdoutTotal
				result["stderr_total_bytes"] = captureResult.StderrTotal
			}
			jsonOutput, _ := json.MarshalIndent(result, "", "  ")
			fmt.Println(string(jsonOutput))
			return nil
		}

		// For non-capture mode, use ExecArgs with options
		userFlag, _ := cmd.Flags().GetInt("user")
		groupFlag, _ := cmd.Flags().GetInt("group")
		envVars, _ := cmd.Flags().GetStringArray("env")
		cwd, _ := cmd.Flags().GetString("cwd")

		// Auto-detect workspace path if --cwd not explicitly set
		if !cmd.Flags().Changed("cwd") {
			cwd = mgr.GetWorkspacePath()
		}

		env := parseExecEnv(envVars)

		opts := container.ExecCommandOptions{
			Cwd:         cwd,
			Env:         env,
			Interactive: tty,
			Timeout:     timeout,
		}

		if cmd.Flags().Changed("user") {
			opts.User = &userFlag
		}
		if cmd.Flags().Changed("group") {
			opts.Group = &groupFlag
		}

		// A non-TTY exec watches its streamed stderr for any output so an
		// exit 1 can be read without an extra Incus call; a TTY exec streams
		// straight to the terminal and always probes an exit 1.
		var saw bool
		if tty {
			err = mgr.ExecArgs(commandArgs, opts)
		} else {
			saw, err = mgr.ExecArgsStreamed(commandArgs, opts)
		}
		if errors.Is(err, container.ErrExecTimedOut) {
			return &ExitCodeError{Code: ExitExecTimeout, Message: "Command stopped: [exec] timeout reached"}
		}
		if err != nil {
			// A TTY exec does not watch its stderr: pass nil so an exit 1
			// probes.
			var sawStderr *bool
			if !tty {
				sawStderr = &saw
			}
			// main prints an ExitCodeError's Message bare, so it carries the
			// "Error: " prefix a plain error would have gotten.
			return &ExitCodeError{
				Code:    execExitCode(containerName, err, sawStderr),
				Message: "Error: command failed: " + err.Error(),
			}
		}

		return nil
	},
}

// parseExecEnv parses coi container exec's --env entries: KEY=VALUE, or a
// bare KEY, which takes the value from coi's own environment (skipped when
// unset), so a caller can keep the value off every command line.
func parseExecEnv(entries []string) map[string]string {
	env := make(map[string]string)
	for _, e := range entries {
		if k, v, ok := strings.Cut(e, "="); ok {
			env[k] = v
		} else if v, ok := os.LookupEnv(e); ok {
			env[e] = v
		}
	}
	return env
}

// containerExistsCmd checks if a container exists
var containerExistsCmd = &cobra.Command{
	Use:   "exists <name>",
	Short: "Check if a container exists",
	Args:  usageArgs(cobra.ExactArgs(1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		mgr := container.NewManager(name)
		exists, err := mgr.Exists()
		if err != nil {
			return incusCheckError("container", err)
		}

		if !exists {
			return &ExitCodeError{Code: 1}
		}

		return nil
	},
}

// containerRunningCmd checks if a container is running
var containerRunningCmd = &cobra.Command{
	Use:   "running <name>",
	Short: "Check if a container is running",
	Args:  usageArgs(cobra.ExactArgs(1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		mgr := container.NewManager(name)
		running, err := mgr.Running()
		if err != nil {
			return incusCheckError("container", err)
		}

		if !running {
			return &ExitCodeError{Code: 1}
		}

		return nil
	},
}

// containerMountCmd mounts a disk to a container
var containerMountCmd = &cobra.Command{
	Use:   "mount <name> <device-name> <source> <path>",
	Short: "Add a disk device to a container",
	Long: `Mount a host directory into a container.

A source that contains coi's own directory (~/.coi) or lies in it is refused.
So is a source that passes through a directory coi cannot read: Incus resolves
the path as root and can follow links inside it.
To allow it, set [security] allow_coi_dir_mounts = true in ~/.coi/config.toml,
in the file $COI_CONFIG points at, or in a profile applied with --profile; this
command applies no [defaults] profile.

Example:
  coi container mount my-container workspace /home/user/project /workspace --shift`,
	Args: usageArgs(cobra.ExactArgs(4)),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		deviceName := args[1]
		source := args[2]
		path := args[3]

		shift, _ := cmd.Flags().GetBool("shift")
		readonly, _ := cmd.Flags().GetBool("readonly")

		if !app.cfg.Security.IsAllowCoiDirMountsEnabled() {
			if err := session.CheckMountSource(source); err != nil {
				return err
			}
		}

		mgr := container.NewManager(name)
		if err := mgr.MountDisk(deviceName, source, path, shift, readonly); err != nil {
			return fmt.Errorf("failed to mount disk: %w", err)
		}

		fmt.Fprintf(os.Stderr, "Disk mounted: %s -> %s:%s\n", source, name, path)
		return nil
	},
}

// containerListCmd lists all containers
var containerListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all containers",
	Long: `List all containers in JSON or text format.

This is a low-level command that provides raw container information,
similar to 'incus list'. For a higher-level view with session info,
use 'coi list' instead.

Examples:
  # List containers in text format (default)
  coi container list

  # List containers in JSON format
  coi container list --format=json`,
	Args: usageArgs(cobra.NoArgs),
	RunE: func(cmd *cobra.Command, args []string) error {
		format, _ := cmd.Flags().GetString("format")
		applyJSONFormatAlias(cmd, &format)

		// Validate format
		if format != "json" && format != "text" {
			return &ExitCodeError{Code: 2, Message: fmt.Sprintf("invalid format '%s': must be 'json' or 'text'", format)}
		}

		// Get raw incus list output
		var output string
		var err error

		if format == "json" {
			output, err = container.IncusOutput("list", "--format=json")
		} else {
			output, err = container.IncusOutput("list")
		}

		if err != nil {
			return fmt.Errorf("failed to list containers: %w", err)
		}

		fmt.Print(output)
		return nil
	},
}

// containerInfoCmd shows detailed information about a container
var containerInfoCmd = &cobra.Command{
	Use:   "info <name>",
	Short: "Show detailed container information",
	Args:  usageArgs(cobra.ExactArgs(1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		format, _ := cmd.Flags().GetString("format")
		applyJSONFormatAlias(cmd, &format)

		// Validate format
		if err := validateTextOrJSON(format); err != nil {
			return err
		}

		var output string
		var err error

		if format == "json" {
			output, err = container.ContainerFullJSON(name)
		} else {
			output, err = container.IncusOutput("info", name)
		}

		if err != nil {
			return fmt.Errorf("failed to get container info: %w", err)
		}

		fmt.Print(output)
		return nil
	},
}

// execExitCode maps a failed `incus exec` to a process exit code. Incus
// exits 1 for its own failures and otherwise passes the command's code
// through, so only 1 is ambiguous — and from client v7.8 a failure without a
// command status exits 255 instead of 1 (cmd/incus/exec.go, run), so 255 is
// ambiguous the same way. The exec's stderr decides how to read them:
// the incus client prints its own error there before it exits, so an empty
// stderr means the 1 or 255 is the command's own code (`test -f`, `grep -q`
// and `pgrep` exit 1 as their normal "no") and no extra Incus call runs. A
// non-empty stderr probes instead: ask Incus whether the container is
// listed. A failed check exits with its own code (3 when Incus is down), a
// container that is not listed exits 4, and a listed one keeps the code.
// The stderr's content is never classified: it carries the command's own
// output, where "connection refused" can mean curl, not Incus. A nil
// sawStderr is a TTY exec, whose stderr streams to the terminal without
// being watched: every ambiguous exit there is probed. An error with no exit
// status at all (the incus binary is missing) never ran the client, so it
// classifies directly. A captured failure (raw format) is a
// *container.ExitError that unwraps to the same *exec.ExitError, so one
// match covers both paths.
func execExitCode(name string, err error, sawStderr *bool) int {
	code := -1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
		code = exitErr.ExitCode()
	}
	if code < 0 {
		return ExitCodeFor(container.ClassifyIncusErr(err, ""))
	}
	if code != 1 && code != 255 {
		return code
	}
	if sawStderr != nil && !*sawStderr {
		return code
	}
	listed, perr := container.NewManager(name).Exists()
	if perr != nil {
		return ExitCodeFor(perr)
	}
	if !listed {
		return ExitContainerNotFound
	}
	return code
}

// captureExitCode maps an ExecArgsCaptureResult error to the reported exit
// status. A [exec] timeout reports ExitExecTimeout regardless of the
// command's own exit status. ClassifyIncusErr may wrap the *container.ExitError
// in a sentinel join, so match with errors.As to keep the command's real exit
// code; a failure that carries no exit status reports ExitGeneric. nil
// reports success.
func captureExitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, container.ErrExecTimedOut) {
		return ExitExecTimeout
	}
	var exitErr *container.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode
	}
	return ExitGeneric
}

// captureError returns the error text exec --capture reports for an
// ExecArgsCaptureResult error. When the error carries a *container.ExitError
// its message alone is reported, so a sentinel wrapped around it by
// ClassifyIncusErr does not prefix the error field.
func captureError(err error) string {
	if err == nil {
		return ""
	}
	var exitErr *container.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.Error()
	}
	return err.Error()
}

func init() {
	// Add flags to launch command
	containerLaunchCmd.Flags().Bool("ephemeral", false, "Create ephemeral container")
	containerLaunchCmd.Flags().StringP("storage", "s", "", "Incus storage pool name (empty = default pool)")

	// Add flags to stop command
	containerStopCmd.Flags().BoolP("force", "f", false, "Force stop")

	// Add flags to delete command
	containerDeleteCmd.Flags().BoolP("force", "f", false, "Force delete even if running")

	// Add flags to exec command
	containerExecCmd.Flags().Int("user", 0, "User ID to run as")
	containerExecCmd.Flags().Int("group", 0, "Group ID to run as")
	containerExecCmd.Flags().StringArray("env", []string{}, "Environment variable (KEY=VALUE, or KEY to pass coi's own value)")
	containerExecCmd.Flags().String("cwd", "", "Working directory (auto-detects from container if not set)")
	containerExecCmd.Flags().Bool("capture", false, "Capture output as JSON")
	containerExecCmd.Flags().String("format", "json", "Output format when using --capture: json or raw")
	containerExecCmd.Flags().BoolP("tty", "t", false, "Allocate a pseudo-terminal (PTY)")

	// Add flags to mount command
	containerMountCmd.Flags().Bool("shift", true, "Enable UID/GID shifting")
	containerMountCmd.Flags().Bool("readonly", false, "Mount as read-only")

	// Add flags to info command
	containerInfoCmd.Flags().String("format", "text", "Output format: text or json")
	containerInfoCmd.Flags().Bool("json", false, "Alias for --format json")

	// Add flags to list command
	containerListCmd.Flags().String("format", "text", "Output format: text or json")
	containerListCmd.Flags().Bool("json", false, "Alias for --format json")

	// Add subcommands to container command
	containerCmd.AddCommand(containerLaunchCmd)
	containerCmd.AddCommand(containerStartCmd)
	containerCmd.AddCommand(containerStopCmd)
	containerCmd.AddCommand(containerDeleteCmd)
	containerCmd.AddCommand(containerProtectCmd)
	containerCmd.AddCommand(containerUnprotectCmd)
	containerCmd.AddCommand(containerExecCmd)
	containerCmd.AddCommand(containerExistsCmd)
	containerCmd.AddCommand(containerRunningCmd)
	containerCmd.AddCommand(containerMountCmd)
	containerCmd.AddCommand(containerListCmd)
	containerCmd.AddCommand(containerInfoCmd)
}
