package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/spf13/cobra"
)

var (
	shutdownForce bool
	shutdownAll   bool
)

var shutdownCmd = &cobra.Command{
	Use: "shutdown [container-name...]",
	// 'close' echoes the verb users already type INSIDE a container, so it is
	// accepted here too. SuggestFor catches the near-miss typo, which cobra
	// would otherwise resolve against command names only (and point at 'logs').
	Aliases:    []string{"close"},
	SuggestFor: []string{"clos"},
	Short:      "Gracefully stop and delete containers",
	Long: `Gracefully stop and delete one or more containers by name.

This attempts a graceful shutdown first, waiting for the timeout before
force-killing if necessary. The container is then deleted — including a
PERSISTENT one, which this removes rather than keeping for reuse.

'coi close' is an accepted alias for this command. It matches the 'close'
wrapper used INSIDE a container for the usual (ephemeral) case — both end
with the container gone. They differ for a persistent container: powering it
off from inside keeps it (stopped) for the next session, whereas this deletes
it. To stop a persistent container without losing it, power it off from
inside, or use 'coi shell' and exit.

Use 'coi list' to see active containers.

Examples:
  coi shutdown coi-abc12345-1     # Graceful shutdown, then delete (60s grace window by default)
  coi close coi-abc12345-1        # Same thing, via the alias
  coi shutdown --all              # Shutdown all containers
  coi shutdown --all --force      # Shutdown all without confirmation

The grace window is configurable via [container] shutdown_timeout (seconds).
`,
	Args: cobra.ArbitraryArgs,
	RunE: shutdownCommand,
}

func init() {
	shutdownCmd.Flags().BoolVarP(&shutdownForce, "force", "f", false, "Skip confirmation prompts")
	shutdownCmd.Flags().BoolVarP(&shutdownAll, "all", "a", false, "Shutdown all containers")
}

func shutdownCommand(cmd *cobra.Command, args []string) error {
	if err := checkContainerArgsUsage(cmd, args, shutdownAll, "shuts down"); err != nil {
		return err
	}

	containerNames, err := resolveContainerArgs(args, shutdownAll, shutdownForce, "Shutdown")
	if err != nil {
		return err
	}
	if containerNames == nil {
		return nil
	}
	containerNames = uniqueNames(containerNames)

	// Graceful-shutdown window is config-driven: [container] shutdown_timeout
	// (settable globally, per project, or per profile).
	shutdownTimeout := app.cfg.Container.ShutdownTimeoutSeconds()

	// Shutdown each container
	shutdown := 0
	var notShutdown []string
	for _, name := range containerNames {
		fmt.Printf("Shutting down container %s (timeout: %ds)...\n", name, shutdownTimeout)
		mgr := container.NewManager(name)

		// Before the state is read: a container that is frozen only for a moment
		// must get the graceful stop. Held for all stops below, which use
		// StopLocked.
		release := container.LockFreezeForStop(cmd.Context(), name, false)
		state, containerIP, err := stateAndFirewallIP(mgr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: Failed to check if %s exists: %v\n", name, err)
			notShutdown = append(notShutdown, name)
			release()
			continue
		}
		if !state.Exists {
			fmt.Fprintf(os.Stderr, "  Warning: Container %s does not exist\n", name)
			notShutdown = append(notShutdown, name)
			release()
			continue
		}

		stopFailed := false
		if state.Running {
			// First attempt graceful stop
			fmt.Printf("  Attempting graceful shutdown...\n")
			gracefulDone := make(chan error, 1)
			go func() {
				gracefulDone <- mgr.StopLocked(false) // graceful stop
			}()

			// Wait for graceful stop or timeout
			select {
			case err := <-gracefulDone:
				if err != nil {
					fmt.Fprintf(os.Stderr, "  Warning: Graceful stop failed: %v\n", err)
					stopFailed = true
				} else {
					fmt.Printf("  Graceful shutdown successful\n")
				}
			case <-time.After(time.Duration(shutdownTimeout) * time.Second):
				// Check if container stopped during timeout (avoids spurious errors)
				// Not Running(): it waits for the lock held here.
				if status, _, _ := container.ListedStatus(name); container.StatusIsRunning(status) {
					fmt.Printf("  Timeout reached, force-killing...\n")
					if err := mgr.StopLocked(true); err != nil {
						fmt.Fprintf(os.Stderr, "  Warning: Force stop failed: %v\n", err)
						stopFailed = true
					}
				} else {
					fmt.Printf("  Container stopped during timeout\n")
				}
			}
			// Kept only when the delete below fails.
			recordUserStop(cmd.Context(), name, "  ")
		} else if state.Frozen {
			// A frozen container is not Running but its processes are only
			// suspended — a graceful shutdown cannot reach them, so the force
			// stop is the shutdown.
			if err := mgr.StopLocked(true); err != nil {
				fmt.Fprintf(os.Stderr, "  Warning: Failed to stop %s: %v\n", name, err)
				stopFailed = true
			}
			recordUserStop(cmd.Context(), name, "  ")
		}

		release()

		// Clean up nft rules BEFORE deleting container
		cleanupContainerFirewall(name, containerIP)

		// A delete-protected container is stopped and kept (see coi kill): the
		// graceful stop is the shutdown that was asked for; it counts only
		// when the stop actually landed.
		if container.DeleteProtected(context.Background(), name) {
			if stopFailed {
				fmt.Fprintf(os.Stderr, "  Warning: %s is delete-protected and was not stopped: it is still running\n", name)
				notShutdown = append(notShutdown, name)
				continue
			}
			shutdown++
			fmt.Printf("  stopped, kept (delete-protected)\n")
			continue
		}

		// Delete container (may already be gone if ephemeral or cleaned by shell process)
		if err := mgr.Delete(true); err != nil {
			// Check if container is already gone — that counts as success
			if exists, existsErr := mgr.Exists(); existsErr == nil && !exists {
				shutdown++
				fmt.Printf("  ✓ Shutdown %s (already removed)\n", name)
			} else {
				fmt.Fprintf(os.Stderr, "  Warning: Failed to delete %s: %v\n", name, err)
				notShutdown = append(notShutdown, name)
			}
		} else {
			shutdown++
			fmt.Printf("  ✓ Shutdown %s\n", name)
		}
	}

	if shutdown > 0 {
		fmt.Printf("\nShutdown %d container(s)\n", shutdown)
	} else {
		fmt.Println("\nNo containers were shutdown")
	}

	// With --all, a container gone since the list is not an error unless
	// nothing was shut down; every named target must be shut down.
	if len(notShutdown) > 0 && (!shutdownAll || shutdown == 0) {
		return fmt.Errorf("failed to shut down %d of %d container(s): %s",
			len(notShutdown), len(containerNames), strings.Join(notShutdown, ", "))
	}

	return nil
}
