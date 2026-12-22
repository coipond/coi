package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
	"github.com/spf13/cobra"
)

var unfreezeCmd = &cobra.Command{
	Use:   "unfreeze [container-name]",
	Short: "Unfreeze a frozen (paused) container",
	Long: `Unfreeze a container that was paused/frozen by the security monitoring system.

When the security monitor detects a threat, it may pause (freeze) the container.
Use this command to unfreeze the container after investigating the threat.

A coi container resumes only under its network policy: an intact policy is
kept as it is; a policy that was torn down is rebuilt — coi blocks egress,
resumes the container, and applies the policy its session ran with. If the
policy cannot be enforced, the container is left frozen and coi exits with
an error.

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

// policyIntact reports whether the container already has a coi forward policy
// (see network.PolicyPresent). A package var so tests can pin the answer.
var policyIntact = network.PolicyPresent

// unfreezeContainer resumes one frozen container. A frozen coi container may
// hold no nft policy (the kept-after-failed-save cleanup tears it down while
// the container stays frozen), so the resume is gated on the policy: an
// intact one is left exactly as it is (it is keyed by the veth and the IP,
// both kept across a freeze, so it filters from the first packet of the
// resume), a missing one is rebuilt around the resume — block egress while
// frozen, start, apply the policy. If the policy cannot be applied the
// container is left frozen and the error names the cause. Containers outside
// coi's naming scheme are resumed as they are.
func (a *App) unfreezeContainer(cmd *cobra.Command, name string) error {
	// Check if container exists and is frozen
	status, err := getContainerStatus(name)
	if err != nil {
		return fmt.Errorf("container %s not found: %w", name, err)
	}

	if !container.StatusIsFrozen(status) {
		return fmt.Errorf("container %s is not frozen (status: %s)", name, status)
	}

	// The veth exists while the container is frozen, so a missing policy can
	// start being rebuilt before the resume: the container never runs
	// unfiltered. An intact policy is not touched — re-applying the caller's
	// config would replace the container's own (its mode, its hosts, its
	// learned addresses).
	rebuildPolicy := false
	var policyCfg *config.Config
	if a.cfg != nil && isCoiContainerName(name) {
		policyCfg, err = a.unfreezePolicyConfig(cmd, name)
		if err != nil {
			return fmt.Errorf("failed to unfreeze container: %w", err)
		}
		if networkPolicyNeeded(&policyCfg.Network) {
			present, known := policyIntact(name)
			if !known || !present {
				rebuildPolicy = true
				if err := preStartIsolation(a, cmd, name, policyCfg); err != nil {
					return fmt.Errorf("failed to unfreeze container: %w", err)
				}
			}
		}
	}

	// Unfreeze the container
	_, err = container.IncusOutput("start", name)
	if err != nil {
		return fmt.Errorf("failed to unfreeze container: %w", err)
	}

	if rebuildPolicy {
		if err := applyStartedIsolation(cmd, name, policyCfg); err != nil {
			if _, pauseErr := container.IncusOutput("pause", name); pauseErr != nil {
				return fmt.Errorf("failed to apply network isolation (%v), and failed to refreeze the container: %v", err, pauseErr)
			}
			return fmt.Errorf("failed to apply network isolation, container left frozen: %v", err)
		}
	}

	if err := container.ClearStateReason(context.Background(), name); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Failed to clear the freeze reason of %s: %v\n", name, err)
	}

	fmt.Fprintf(os.Stderr, "Unfroze container: %s\n", name)
	return nil
}

// unfreezePolicyConfig resolves the network config an unfreeze applies: the
// [defaults] profile over the caller's config, replaced by the network
// section the container's own session saved when that state is fresh — the
// policy the session ran (and its monitor froze) with, which is not what the
// person running unfreeze happens to have configured.
func (a *App) unfreezePolicyConfig(cmd *cobra.Command, name string) (*config.Config, error) {
	if err := a.applyDefaultProfileForOps(cmd); err != nil {
		return nil, err
	}
	return a.monitoredSessionConfig(name), nil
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
			if err := a.unfreezeContainer(cmd, name); err != nil {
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
