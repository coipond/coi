package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

var unfreezeCmd = &cobra.Command{
	Use:   "unfreeze [container-name]",
	Short: "Unfreeze a frozen (paused) container",
	Long: `Unfreeze a container that was paused/frozen by the security monitoring system.

When the security monitor detects a threat, it may pause (freeze) the container.
Use this command to unfreeze the container after investigating the threat.

A container is also frozen when a [security] secret_paths file was replaced on
the host and could not be hidden again. This command then hides the file first,
and leaves the container frozen if that fails.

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
		return unfreezeContainer(containerName)
	}

	// Unfreeze all frozen Coi containers
	return unfreezeAllFrozen()
}

// unfreezeContainer resumes the frozen container name. One that was frozen
// because a secret_paths file could not be hidden again stays frozen until
// the file is hidden.
func unfreezeContainer(name string) error {
	defer container.LockFreeze(context.Background(), name)()
	// Check if container exists and is frozen
	status, err := getContainerStatus(name)
	if err != nil {
		return fmt.Errorf("container %s not found: %w", name, err)
	}

	if !container.StatusIsFrozen(status) {
		return fmt.Errorf("container %s is not frozen (status: %s)", name, status)
	}

	if err := rehideBeforeResume(name); err != nil {
		return err
	}

	// Unfreeze the container
	_, err = container.IncusOutput("start", name)
	if err != nil {
		return fmt.Errorf("failed to unfreeze container: %w", err)
	}
	if err := container.ClearStateReason(context.Background(), name); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Failed to clear the freeze reason of %s: %v\n", name, err)
	}

	fmt.Fprintf(os.Stderr, "Unfroze container: %s\n", name)
	return nil
}

// rehideBeforeResume hides the secret_paths files of the frozen container
// name, when it was frozen because that failed. On an error the container
// must stay frozen.
func rehideBeforeResume(name string) error {
	reason, err := container.ConfigGetUncached(context.Background(), name, container.StateReasonConfigKey)
	if err != nil {
		return fmt.Errorf("failed to read why %s is frozen: %w", name, err)
	}
	if container.StateReason(reason) != container.StateReasonSecretPaths {
		return nil
	}
	if err := session.RehideSecrets(name); err != nil {
		return fmt.Errorf("container %s stays frozen, its secret_paths files could not be hidden: %w", name, err)
	}
	return nil
}

func unfreezeAllFrozen() error {
	// List all Coi containers
	output, err := container.IncusOutput("list", "--format", "csv", "-c", "ns")
	if err != nil {
		return fmt.Errorf("failed to list containers: %w", err)
	}

	lines := strings.Split(strings.TrimSpace(output), "\n")
	unfrozeCount := 0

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
			if err := unfreezeContainer(name); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to unfreeze %s: %v\n", name, err)
			} else {
				unfrozeCount++
			}
		}
	}

	if unfrozeCount == 0 {
		fmt.Fprintln(os.Stderr, "No frozen Coi containers found")
	} else {
		fmt.Fprintf(os.Stderr, "Unfroze %d container(s)\n", unfrozeCount)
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
