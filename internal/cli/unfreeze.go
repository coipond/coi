package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

var unfreezeCmd = &cobra.Command{
	Use:   "unfreeze [container-name]",
	Short: "Unfreeze a frozen (paused) container",
	Long: `Unfreeze a container that was paused/frozen by the security monitoring system.

When the security monitor detects a threat, it may pause (freeze) the container.
Use this command to unfreeze the container after investigating the threat.

A coi container resumes only under its network policy: an intact policy is
kept as it is; a torn-down one is rebuilt — coi blocks egress, resumes the
container, and applies the policy the container's session saved. With no
saved policy, the container resumes only when a complete policy is
verifiably in place; otherwise, or when the policy cannot be enforced, the
container is left frozen and coi exits with an error.

A coi container also resumes only with its [security] secret_paths files
hidden: this command sets their masks again first, and leaves the container
frozen if that fails.

Examples:
  coi unfreeze coi-abc123-1    # Unfreeze a specific frozen container
  coi unfreeze                  # Unfreeze all frozen Coi containers`,
	Args: usageArgs(cobra.MaximumNArgs(1)),
	RunE: runUnfreeze,
}

func runUnfreeze(cmd *cobra.Command, args []string) error {
	if len(args) == 1 {
		// Unfreeze specific container (with alias resolution)
		containerName := args[0]
		if resolved, err := alias.ResolveAliasForFrozen(containerName); err == nil {
			containerName = resolved
		} else if !alias.IsContainerName(containerName) {
			return err
		}
		return app.unfreezeContainer(cmd, containerName)
	}

	// Unfreeze all frozen Coi containers
	return app.unfreezeAllFrozen(cmd)
}

// policyIntact reports whether the container's full policy for the mode is
// in place (see network.PolicyIntact). A package var so tests can pin the
// answer.
var policyIntact = network.PolicyIntact

// nftUsable reports whether the policy can be enforced with nft. A package
// var so tests can pin the answer.
var nftUsable = network.NftUsable

// errNotFrozen is the error of unfreezeContainer for a container in any other
// state.
var errNotFrozen = errors.New("not frozen")

// unfreezeContainer resumes one frozen container with its secret_paths files
// hidden and under its network policy (see resumeFrozenContainer).
func (a *App) unfreezeContainer(cmd *cobra.Command, name string) error {
	release := container.LockFreeze(context.Background(), name)
	defer func() { release() }()

	// Check if container exists and is frozen
	status, err := getContainerStatus(name)
	if err != nil {
		return fmt.Errorf("container %s not found: %w", name, err)
	}

	if !container.StatusIsFrozen(status) {
		return fmt.Errorf("container %s is %w (status: %s)", name, errNotFrozen, status)
	}

	if err := a.resumeFrozenContainer(cmd, name, &release); err != nil {
		return fmt.Errorf("failed to unfreeze container: %w", err)
	}

	fmt.Fprintf(os.Stderr, "Unfroze container: %s\n", name)
	return nil
}

// resumeFrozenContainer resumes one frozen container under its network
// policy. A frozen coi container may hold no nft policy (the
// kept-after-failed-save cleanup tears it down while the container stays
// frozen), so the resume is gated on the policy the container's session
// saved: an intact one is left exactly as it is (it is keyed by the veth and
// the IP, both kept across a freeze, so it filters from the first packet of
// the resume), a torn-down one is rebuilt around the resume — block egress
// while frozen, start, apply the saved policy. With no saved policy at all
// (an older coi or a non-session container) the resume proceeds only on a
// verifiably complete policy; with a policy nft cannot enforce the container
// would run unfiltered: either way the container stays frozen and the error
// names the cause and the way out. Its secret_paths masks are set again first
// (rehideBeforeResume), and its freeze reason is cleared after the resume.
// Containers outside coi's naming scheme are resumed as they are. The caller
// names the command in the error.
//
// release is the caller's hold on the freeze lock. It is let go during a
// policy rebuild, which takes longer than others wait for the lock while the
// container runs, and then replaced by a new one.
func (a *App) resumeFrozenContainer(cmd *cobra.Command, name string, release *func()) error {
	ctx := context.Background() // a cancelled command must still refreeze

	// Read once, up front: every change drops the config cache.
	reason, reasonErr := container.ConfigGet(ctx, name, container.StateReasonConfigKey)
	reasonKeys := container.StateReasonKeysSet(ctx, name)

	if isCoiContainerName(name) {
		if err := rehideBeforeResume(name); err != nil {
			return err
		}
	}

	// The veth exists while the container is frozen, so a missing policy can
	// start being rebuilt before the resume: the container never runs
	// unfiltered. An intact policy is not touched — re-applying anything
	// would replace the container's own (its mode, its hosts, its learned
	// addresses).
	rebuildPolicy := false
	var policyCfg *config.Config
	if a.cfg != nil && isCoiContainerName(name) {
		cfg, ok := a.sessionSavedNetwork(name)
		if !ok {
			// No saved policy (a container started before this coi version,
			// or outside a session): resume only when the complete enforcing
			// policy is verifiably in place — coi cannot rebuild what it does
			// not know, and must not resume on a half policy.
			if intact, known := policyIntact(name, config.NetworkModeRestricted); !known || !intact {
				return fmt.Errorf("no saved network policy for %s and its current rules are not a complete coi policy, so it stays frozen: %s", name, noSavedPolicyRemedy(name))
			}
		} else {
			policyCfg = cfg
			present, known := policyIntact(name, cfg.Network.Mode)
			switch {
			case known && present:
				// The container's own policy is in place: bare resume.
			case nftUsable(&cfg.Network):
				rebuildPolicy = true
				if err := preStartIsolation(a, cmd, name, cfg, true); err != nil {
					return err
				}
			case networkPolicyNeeded(&cfg.Network):
				return network.PolicyEnforceError(&cfg.Network)
				// else: open or learn without the metadata block and no usable
				// nft — nothing to enforce, resume as before.
			}
		}
	}

	if _, err := container.IncusOutput("start", name); err != nil {
		return err
	}
	// Before the lock is released: a freeze during the rebuild sets its own
	// reason, which must stay.
	if err := container.UnsetStateReasonKeys(ctx, name, reasonKeys); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Failed to clear the freeze reason of %s: %v\n", name, err)
	}

	if rebuildPolicy {
		(*release)()
		err := applyStartedIsolation(cmd, name, policyCfg)
		*release = container.LockFreeze(ctx, name)
		if err != nil {
			already, pauseErr := container.Freeze(ctx, name)
			if pauseErr != nil {
				return fmt.Errorf("failed to apply network isolation (%v), and failed to refreeze the container: %v", err, pauseErr)
			}
			if !already && reasonErr == nil && reason != "" {
				if err := container.SetStateReason(ctx, name, container.StateReason(reason)); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: Failed to record why %s is frozen: %v\n", name, err)
				}
			}
			return fmt.Errorf("failed to apply network isolation, container left frozen: %v", err)
		}
	}
	return nil
}

// rehideBeforeResume sets the secret_paths masks of the frozen container name
// again: the host may have replaced a file since. On an error the container
// must stay frozen. The caller holds the freeze lock.
func rehideBeforeResume(name string) error {
	if !container.HasSecretMasks(name) {
		return nil
	}
	if err := session.RehideSecrets(name); err != nil {
		return fmt.Errorf("container %s stays frozen, its secret_paths files could not be hidden: %w", name, err)
	}
	return nil
}

// noSavedPolicyRemedy is the no-saved-policy remedy, shared by `coi unfreeze`
// and `coi container start`. The force stop comes first: neither command can
// verify a frozen container's rules against a policy that was never saved,
// so the frozen processes must be gone before a start applies the caller's
// configured policy.
func noSavedPolicyRemedy(name string) string {
	return fmt.Sprintf("run 'coi container stop --force %s' and then 'coi container start %s' to start it with your configured policy (Incus deletes an ephemeral container when it stops: run 'coi persist %s' before the stop to keep it), or 'coi kill %s' to remove it", name, name, name, name)
}

// unfreezeAllFrozen resumes every frozen coi container. A container that
// fails to resume stays frozen and is reported, the others continue, and the
// command still exits with an error.
func (a *App) unfreezeAllFrozen(cmd *cobra.Command) error {
	// List all Coi containers
	output, err := container.IncusOutput("list", "--format", "csv", "-c", "ns")
	if err != nil {
		return fmt.Errorf("failed to list containers: %w", err)
	}

	lines := strings.Split(strings.TrimSpace(output), "\n")
	unfrozeCount := 0
	var failedNames []string

	for _, line := range lines {
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}

		name := parts[0]
		status := parts[1]

		// Only unfreeze frozen Coi containers
		if !isCoiContainerName(name) {
			continue
		}

		if container.StatusIsFrozen(status) {
			err := a.unfreezeContainer(cmd, name)
			if errors.Is(err, errNotFrozen) {
				continue // it was frozen only for a moment
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to unfreeze %s: %v\n", name, err)
				failedNames = append(failedNames, name)
			} else {
				unfrozeCount++
			}
		}
	}

	if unfrozeCount > 0 {
		fmt.Fprintf(os.Stderr, "Unfroze %d container(s)\n", unfrozeCount)
	} else if len(failedNames) == 0 {
		fmt.Fprintln(os.Stderr, "No frozen Coi containers found")
	}

	// A failed container stays frozen; the error keeps the non-zero exit so a
	// script cannot miss it (each cause is in the warning above).
	if len(failedNames) > 0 {
		return fmt.Errorf("failed to unfreeze %d container(s): %s", len(failedNames), strings.Join(failedNames, ", "))
	}
	return nil
}

func getContainerStatus(name string) (string, error) {
	status, listed, err := container.ListedStatus(name)
	if err != nil {
		return "", err
	}
	if !listed {
		return "", fmt.Errorf("container not found")
	}
	// Normalize status
	if container.StatusIsFrozen(status) {
		return "Frozen", nil
	}
	return status, nil
}
