package session

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
)

// WorkspaceConfigKey records the host workspace on the container, so `coi top`
// maps a running container to its workspace without reading saved sessions.
const WorkspaceConfigKey = "user.coi.workspace"

// PersistentConfigKey records whether the session keeps the container
// ("true"/"false"), so `coi list` shows the mode without reading saved
// sessions.
const PersistentConfigKey = "user.coi.persistent"

// DeleteProtectionConfigKey marks a container protected from deletion by
// coi's [container] delete_protection ("true"), alongside Incus' own
// security.protection.delete. The coi marker tells protected containers set
// by coi from ones protected by hand, and `coi list` shows it.
const DeleteProtectionConfigKey = "user.coi.delete_protection"

// SetDeleteProtection turns delete protection on for a container: Incus' own
// key plus the coi marker, as one unit. The coi marker alone protects
// nothing — only the Incus key makes Incus refuse the delete.
func SetDeleteProtection(ctx context.Context, containerName string) error {
	if _, err := container.ConfigSetIfChanged(ctx, containerName, container.IncusDeleteProtectionConfigKey, "true"); err != nil {
		return err
	}
	_, err := container.ConfigSetIfChanged(ctx, containerName, DeleteProtectionConfigKey, "true")
	return err
}

// DeleteProtectionNote is the reuse-reconcile note: the container already
// carries delete protection that the current config cannot remove (reconcile
// only turns protection ON), so the message names the override command.
func DeleteProtectionNote(containerName string) string {
	return fmt.Sprintf("%s is delete-protected; config changes never remove it. To delete it: %s", containerName, container.UnprotectRemedy(containerName))
}

// 5. Create and configure the container (unless reusing), and set/update
// alias, workspace and persistence metadata for running-container lookup.
func (st *setupState) phaseCreateContainer(ctx context.Context) (Teardown, error) {
	// Always launch as non-ephemeral so we can save session data even if container is stopped
	// (e.g., via 'sudo shutdown 0' from within). Cleanup will delete unless persistent mode is configured.
	var teardown Teardown
	if !st.skipLaunch {
		teardown = st.launchTeardown(ctx, true)
		if err := createAndStartContainer(ctx, st.result, &st.opts, st.image, st.result.ContainerName); err != nil {
			return teardown, err
		}
		st.containerStarted = true
	}

	// Set/update alias metadata on container (for running-container lookup).
	// This runs for both new and reused containers so alias changes are propagated.
	if st.opts.Alias != "" {
		if _, err := container.ConfigSetIfChanged(context.Background(), st.result.ContainerName, "user.coi.alias", st.opts.Alias); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Failed to set alias metadata: %v", err))
		}
	}
	// A fresh container gets the key at init; a reused one may predate it or
	// have had its workspace moved (session_name). An explicit --container
	// keeps its own workspace mounted (see the remount in Setup), so its key
	// stays too.
	if st.skipLaunch && st.opts.ContainerName == "" && st.opts.WorkspacePath != "" {
		if _, err := container.ConfigSetIfChanged(context.Background(), st.result.ContainerName, WorkspaceConfigKey, st.opts.WorkspacePath); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Failed to set workspace metadata: %v", err))
		}
	}
	if st.skipLaunch {
		if _, err := container.ConfigSetIfChanged(context.Background(), st.result.ContainerName, PersistentConfigKey, strconv.FormatBool(st.opts.Persistent)); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Failed to set persistence metadata: %v", err))
		}
		// Reconcile only turns protection ON: a config edit back to false must
		// never silently unprotect an existing container, so the note names the
		// override command instead of clearing the keys.
		if st.opts.DeleteProtection {
			if err := SetDeleteProtection(context.Background(), st.result.ContainerName); err != nil {
				st.opts.Logger(fmt.Sprintf("Warning: Failed to set delete protection: %v", err))
			}
		} else if container.DeleteProtectedLocal(context.Background(), st.result.ContainerName) {
			st.opts.Logger("Note: " + DeleteProtectionNote(st.result.ContainerName))
		}
		if err := container.ClearStateReason(context.Background(), st.result.ContainerName); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Failed to clear the stop reason: %v", err))
		}
	}
	return teardown, nil
}

// 5.1 The container now exists and is running: let the caller release the
// launch lock (see AcquireLaunchLock).
func (st *setupState) phaseContainerUp(_ context.Context) (Teardown, error) {
	if st.opts.OnContainerUp != nil {
		st.opts.OnContainerUp()
	}
	return nil, nil
}

// 6. Wait for the container to become ready.
func (st *setupState) phaseWaitReady(ctx context.Context) (Teardown, error) {
	readyTimeout := st.opts.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = 30
	}
	if err := WaitForReady(ctx, st.result.Manager, readyTimeout, st.opts.Logger); err != nil {
		var stopped *bootStoppedError
		if errors.As(err, &stopped) {
			stopped.removed = st.removesOnFailure()
		}
		return nil, AnnotateReadyTimeout(err, st.opts.LimitsConfig)
	}
	return nil, nil
}

// removesOnFailure reports whether a failed setup deletes the container: one
// this launch created that is not delete-protected (launchTeardown).
func (st *setupState) removesOnFailure() bool {
	return !st.skipLaunch && !st.opts.DeleteProtection
}

// 6.8 Wait for the container's IPv4 address, renewing DHCP and restarting
// the container once if it never arrives (see address_wait.go). Runs after
// the disk/config steps that survive a restart — so a slow-but-healthy DHCP
// overlaps with them — and right before the first step a restart would
// undo: the forwarded sockets.
func (st *setupState) phaseWaitAddress(ctx context.Context) (Teardown, error) {
	err := ensureContainerAddress(ctx, st.result.ContainerName, AddressWaitOptions{
		Network:      st.opts.Network.Config,
		MayRestart:   st.containerStarted,
		Isolate:      func() error { return applyBootIsolation(st.result, &st.opts) },
		ReadyTimeout: st.opts.ReadyTimeout,
		Logger:       st.opts.Logger,
	})
	if err != nil {
		return nil, st.unwindAddressWait(err)
	}
	return nil, nil
}

// unwindAddressWait handles a failed or interrupted address wait. Only open
// mode does anything here: it stops the container the way stopOpenUnisolated
// does for a failed setup-network — open mode installs no isolation chain,
// so a container that never got its address must not keep running — and says
// so in the error, keeping the wait's exit-7 sentinel. A failed stop keeps
// the boot block and is reported. The other modes leave the container alone:
// if this launch started it, the launch teardown the pipeline already holds
// removes or stops it and lifts the boot isolation there; if it was running
// before this launch, the attach must not touch it and its chains stay on.
// The restart path may have stopped the container already, so a stop is only
// tried when Incus does not report it stopped (or cannot tell).
func (st *setupState) unwindAddressWait(waitErr error) error {
	cfg := st.opts.Network.Config
	if cfg == nil || !cfg.Mode.IsOpen() {
		return waitErr
	}
	name := st.result.ContainerName
	stopped, err := st.result.Manager.Stopped()
	if err != nil || !stopped {
		if stopErr := st.result.Manager.Stop(true); stopErr != nil {
			return fmt.Errorf("%w (and stopping the container failed: %v)", waitErr, stopErr)
		}
	}
	// Without usable nft no boot block went in.
	if network.NftUsable(cfg) {
		if err := network.RemoveBootBlockRule(name); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: failed to remove boot block rule for %s: %v", name, err))
		}
	}
	return fmt.Errorf("container stopped: %w", waitErr)
}

// 6.1 Configure the Docker bridge CIDR to prevent IP conflicts.
func (st *setupState) phaseConfigureDockerBridge(_ context.Context) (Teardown, error) {
	// Written whenever Docker is enabled — on reuse too, not only fresh
	// launches: a persistent container created with docker=false and later
	// flipped to docker=true has no daemon.json yet. The write is idempotent.
	// Skipped for an explicit --container attach ("use it as it is").
	if st.opts.ContainerName == "" && hardeningPolicyFrom(&st.opts).DockerEnabled() {
		if err := ConfigureDockerDaemon(st.result.Manager, st.opts.Logger); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Failed to configure Docker daemon: %v", err))
		}
	}
	return nil, nil
}

// 6 (cont). Size /tmp to prevent space exhaustion in big builds (POST-start,
// fresh launches and restarted persistent containers).
func (st *setupState) phaseSizeTmpfs(_ context.Context) (Teardown, error) {
	switch {
	case !st.skipLaunch:
		ApplyTmpfsSizing(st.result.Manager, st.opts.LimitsConfig, st.opts.Logger)
	case st.restarted:
		ReapplyTmpfsSizing(st.result.Manager, st.opts.LimitsConfig, st.opts.Logger)
	default:
		return nil, nil
	}
	ApplyTmpCleanup(st.result.Manager, st.opts.LimitsConfig, st.opts.Logger)
	return nil, nil
}

// 6.4 Finalize the execution context by probing the container for the `code`
// user; run as root only when the image has none. A probe that FAILED (incus
// error, unparseable output) stops the session: it must not be mistaken for
// "no code user".
func (st *setupState) phaseDetectUser(_ context.Context) (Teardown, error) {
	hasCodeUser, err := DetectCodeUser(st.result.Manager, container.CodeUser)
	if err != nil {
		return nil, fmt.Errorf("probe container for %s user: %w", container.CodeUser, err)
	}
	st.hasCodeUser = hasCodeUser
	st.result.RunAsRoot = !hasCodeUser
	if st.result.RunAsRoot {
		st.result.HomeDir = "/root"
	} else {
		st.result.HomeDir = "/home/" + container.CodeUser
	}
	return nil, nil
}

// 6.5 Remap the container user UID/GID if the configured UID differs from the
// image default (1000).
func (st *setupState) phaseRemapUID(_ context.Context) (Teardown, error) {
	if !st.skipLaunch && st.hasCodeUser && container.CodeUID != 1000 {
		if err := RemapContainerUser(st.result.Manager, st.opts.Logger, "usermod's home-directory ownership walk hit an unwritable path"); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// 6.5.1 Apply [security] passwordless_sudo before anything runs as the code
// user. Turning sudo off fails the session when it does not take; turning it
// back on rides along with the context exec (a no-op unless an earlier
// session turned it off).
func (st *setupState) phaseSudoPolicy(_ context.Context) (Teardown, error) {
	if st.opts.Security.NoSudo {
		if st.result.RunAsRoot {
			return nil, fmt.Errorf("security.passwordless_sudo = false: the session would run as root (no %s user in the image)", container.CodeUser)
		}
		return nil, DisableSudo(st.result.Manager, st.opts.Logger)
	}
	if st.skipLaunch {
		st.pendingGuestOps = append(st.pendingGuestOps, restoreSudoOp())
	}
	return nil, nil
}
