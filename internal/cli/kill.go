package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
	"github.com/spf13/cobra"
)

var (
	killForce bool
	killAll   bool
)

var killCmd = &cobra.Command{
	Use:   "kill [container-name...]",
	Short: "Force stop and delete containers immediately",
	Long: `Force stop and delete one or more containers by name.

This immediately force-kills containers without waiting for graceful shutdown.
For graceful shutdown, use 'coi shutdown' instead.

Use 'coi list' to see active containers.

Examples:
  coi kill claude-abc12345-1           # Force kill specific container
  coi kill claude-abc12345-1 claude-xyz78901-2  # Force kill multiple containers
  coi kill --all                       # Force kill all containers (with confirmation)
  coi kill --all --force               # Force kill all without confirmation
`,
	Args: cobra.ArbitraryArgs,
	RunE: killCommand,
}

func init() {
	killCmd.Flags().BoolVarP(&killForce, "force", "f", false, "Skip confirmation prompts")
	killCmd.Flags().BoolVarP(&killAll, "all", "a", false, "Kill all containers")
}

// resolveContainerArgs resolves container names from args (with alias support) or --all flag.
// Returns the resolved container names, or nil if the user cancelled or there are no containers.
// The action parameter is used in prompts (e.g., "Kill", "Shutdown").
func resolveContainerArgs(args []string, all bool, force bool, action string) ([]string, error) {
	var containerNames []string

	if all {
		containers, err := listActiveContainers()
		if err != nil {
			return nil, fmt.Errorf("failed to list containers: %w", err)
		}

		if len(containers) == 0 {
			fmt.Printf("No containers to %s\n", action)
			return nil, nil
		}

		for _, c := range containers {
			containerNames = append(containerNames, c.Name)
		}

		fmt.Printf("Found %d container(s):\n", len(containerNames))
		for _, name := range containerNames {
			fmt.Printf("  - %s\n", name)
		}

		if !force {
			if !confirmYN(fmt.Sprintf("\n%s all these containers? [y/N]: ", action)) {
				fmt.Println("Cancelled.")
				return nil, nil
			}
		}
	} else {
		if len(args) == 0 {
			return nil, &ExitCodeError{Code: ExitUsage, Message: "no container names provided - use 'coi list' to see active containers"}
		}
		containerNames = make([]string, 0, len(args))
		for _, arg := range args {
			name, err := resolveNameOrAlias(arg)
			if err != nil {
				return nil, err
			}
			containerNames = append(containerNames, name)
		}

		if !force && len(containerNames) > 1 {
			if !confirmYN(fmt.Sprintf("%s %d container(s)? [y/N]: ", action, len(containerNames))) {
				fmt.Println("Cancelled.")
				return nil, nil
			}
		}
	}

	return containerNames, nil
}

// checkContainerArgsUsage rejects --slot and names given with --all. --slot is
// a root flag, so the command parses it; it would otherwise be ignored and act
// on the slot the name resolves to. allVerb describes --all ("kills").
func checkContainerArgsUsage(cmd *cobra.Command, args []string, all bool, allVerb string) error {
	if cmd.Flags().Changed("slot") {
		return &ExitCodeError{Code: ExitUsage, Message: fmt.Sprintf("coi %s does not take --slot: name the slot as <alias>-<N> or use the container name", cmd.Name())}
	}
	if all && len(args) > 0 {
		return &ExitCodeError{Code: ExitUsage, Message: fmt.Sprintf("--all %s every container: give container names or --all, not both", allVerb)}
	}
	return nil
}

func killCommand(cmd *cobra.Command, args []string) error {
	if err := checkContainerArgsUsage(cmd, args, killAll, "kills"); err != nil {
		return err
	}

	containerNames, err := resolveContainerArgs(args, killAll, killForce, "Kill")
	if err != nil {
		return err
	}
	if containerNames == nil {
		return nil
	}
	containerNames = uniqueNames(containerNames)

	// Kill each container
	killed := 0
	var notKilled []string
	for _, name := range containerNames {
		fmt.Printf("Killing container %s...\n", name)
		mgr := container.NewManager(name)

		state, containerIP, err := stateAndFirewallIP(mgr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: Failed to check if %s exists: %v\n", name, err)
			notKilled = append(notKilled, name)
			continue
		}
		if !state.Exists {
			fmt.Fprintf(os.Stderr, "  Warning: Container %s does not exist\n", name)
			notKilled = append(notKilled, name)
			continue
		}

		// A frozen container is not Running but its processes are only
		// suspended: the force stop is what ends them.
		stopFailed := false
		if state.Running || state.Frozen {
			if err := mgr.Stop(true); err != nil {
				fmt.Fprintf(os.Stderr, "  Warning: Failed to stop %s: %v\n", name, err)
				stopFailed = true
			}
		}

		// Clean up nft rules BEFORE deleting container
		// This ensures we remove any rules that were created for this container
		cleanupContainerFirewall(name, containerIP)

		// A delete-protected container is stopped and kept: killing is the
		// request to end the agent now, and the stop does that; the delete is
		// what protection refuses. It counts as killed — the kill succeeded —
		// only when the stop actually landed.
		if container.DeleteProtected(context.Background(), name) {
			if stopFailed {
				fmt.Fprintf(os.Stderr, "  Warning: %s is delete-protected and was not stopped: it is still running\n", name)
				notKilled = append(notKilled, name)
				continue
			}
			killed++
			fmt.Printf("  stopped, kept (delete-protected)\n")
			continue
		}

		// Delete container.
		//
		// An instance that is already gone counts as killed. Stopping a container
		// ends the coi session that owns it, and that session deletes its own
		// ephemeral container — so the delete below routinely races that cleanup and
		// finds the instance already removed. Reporting that as a failure meant
		// `coi kill` printed "No containers were killed" and exited non-zero about a
		// container it had, in fact, just killed.
		err = mgr.Delete(true)
		switch {
		case err == nil, container.IsNotFoundErr(err):
			killed++
			fmt.Printf("  ✓ Killed %s\n", name)
		default:
			// A delete can also lose a race to a concurrent delete of the SAME
			// instance (the session's own ephemeral cleanup, or another `coi kill`).
			// Incus reports the loser with messages like "A matching non-reusable
			// operation has now succeeded" — the instance is gone, but the error
			// text varies by race window and incus version. Rather than pattern-
			// match every phrasing, re-check the actual end state: if the instance
			// is no longer there, the delete effectively succeeded and it counts as
			// killed. Only a delete error that leaves the instance PRESENT is a real
			// failure.
			if exists, chkErr := mgr.Exists(); chkErr == nil && !exists {
				killed++
				fmt.Printf("  ✓ Killed %s\n", name)
			} else {
				fmt.Fprintf(os.Stderr, "  Warning: Failed to delete %s: %v\n", name, err)
				notKilled = append(notKilled, name)
			}
		}
	}

	if killed > 0 {
		fmt.Printf("\nKilled %d container(s)\n", killed)
	} else {
		fmt.Println("\nNo containers were killed")
	}

	// With --all, a container gone since the list is not an error unless
	// nothing was killed; every named target must be killed.
	if len(notKilled) > 0 && (!killAll || killed == 0) {
		return fmt.Errorf("failed to kill %d of %d container(s): %s",
			len(notKilled), len(containerNames), strings.Join(notKilled, ", "))
	}

	return nil
}

// uniqueNames drops repeated names, keeping the first of each: a name given
// twice (or an alias and the container name it resolves to) is one target.
func uniqueNames(names []string) []string {
	seen := make(map[string]bool, len(names))
	out := names[:0]
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// cleanupNftRulesForIP removes any nft rules associated with a container IP
func cleanupNftRulesForIP(containerIP string) error {
	if containerIP == "" {
		return nil
	}

	// Create a temporary firewall manager to remove rules for this IP
	fm := network.NewNftManager(containerIP, "")
	return fm.RemoveRules()
}

// cleanupNftMonitoringRulesForIP removes any NFT monitoring rules for a container IP
func cleanupNftMonitoringRulesForIP(containerIP string) error {
	return network.CleanupNFTMonitoringRules(containerIP)
}
