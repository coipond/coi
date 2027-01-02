package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/terminal"
	"github.com/spf13/cobra"
)

var (
	attachWithBash bool
	attachSlot     int
)

var attachCmd = &cobra.Command{
	Use:   "attach [container-name]",
	Short: "Attach to a running AI coding session",
	Long: `Attach to a running AI coding session in a container.

If no container name is provided, lists all running sessions.
If only one session is running, attaches to it automatically.

Examples:
  coi attach                    # List sessions or auto-attach if only one
  coi attach claude-abc123-1    # Attach to specific session
  coi attach --slot=1           # Attach to slot 1 for current workspace
  coi attach --bash             # Attach to bash shell instead of tmux session
  coi attach coi-123 --bash     # Attach to specific container with bash`,
	Args: usageArgs(cobra.MaximumNArgs(1)),
	RunE: app.attachCommand,
}

func init() {
	attachCmd.Flags().BoolVar(&attachWithBash, "bash", false, "Attach to bash shell instead of tmux session")
	attachCmd.Flags().IntVar(&attachSlot, "slot", 0, "Slot number to attach to (requires workspace context)")
}

func (a *App) attachCommand(cmd *cobra.Command, args []string) error {
	if err := validateSlotFlag(attachSlot); err != nil {
		return err
	}
	if attachSlot > 0 && len(args) > 0 {
		return &ExitCodeError{Code: ExitUsage, Message: "give a container name or --slot, not both"}
	}
	// A profile-carried session_name changes which container this workspace
	// resolves to, so the operational commands apply the same [defaults]
	// profile fallback the launch used (error-tolerantly, per #607).
	if err := a.applyDefaultProfileForOps(cmd); err != nil {
		return err
	}
	var targetContainer string

	// If --slot is provided, calculate container name from workspace and slot
	if attachSlot > 0 {
		// Resolve workspace path
		workspacePath, err := filepath.Abs(a.workspace)
		if err != nil {
			return fmt.Errorf("failed to resolve workspace path: %w", err)
		}

		// Calculate container name for this workspace+slot
		targetContainer = session.ContainerName(workspacePath, a.sessionName(), attachSlot)

		// Verify it exists and is running
		mgr := container.NewManager(targetContainer)
		running, err := mgr.Running()
		if err != nil || !running {
			return fmt.Errorf("container %s not found or not running", targetContainer)
		}

		fmt.Printf("Attaching to %s (slot %d)...\n", targetContainer, attachSlot)
	} else {
		names, err := container.ListRunningContainerNames(session.ContainerPattern())
		if err != nil {
			return fmt.Errorf("failed to list containers: %w", err)
		}
		target, running := selectAttachTarget(names)

		// If container name provided, use it (with alias resolution)
		if len(args) > 0 {
			targetContainer = args[0]
			if resolved, err := alias.ResolveAliasForRunning(targetContainer); err == nil {
				targetContainer = resolved
			} else if !alias.IsContainerName(targetContainer) {
				return err
			}
			// Verify it exists and is running
			found := false
			for _, c := range running {
				if c == targetContainer {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("container %s not found or not running", targetContainer)
			}
		} else if target != "" {
			// Auto-attach if only one session
			targetContainer = target
			fmt.Printf("Attaching to %s...\n", targetContainer)
		} else if len(running) == 0 {
			// No container name provided and no sessions running
			fmt.Println("No active sessions")
			return nil
		} else {
			// Multiple sessions - show list
			fmt.Println("Active sessions:")
			for i, c := range running {
				fmt.Printf("  %d. %s\n", i+1, c)
			}
			fmt.Printf("\nUse: coi attach <container-name>\n")
			return nil
		}
	}

	// Attach to container (tmux or bash)
	warnUnfilteredAgentForward(targetContainer, container.NewManager(targetContainer))
	if attachWithBash {
		return attachToContainerWithBash(targetContainer)
	}
	return attachToContainer(container.NewManager(targetContainer), targetContainer)
}

// agentDeviceReader reads one device's config from the instance config
// cache; *container.Manager satisfies it and tests fake it.
type agentDeviceReader interface {
	DeviceConfig(name string) (map[string]string, bool)
}

// warnUnfilteredAgentForward warns when a running container's ssh-agent device
// still points at the host agent directly: a container set up by an older coi
// and not yet restarted keeps that forward, and attach is where a user meets
// it. A device that matches the filtering relay's socket is fine, and one that
// is absent means nothing is forwarded. The device is read through the plain
// (non-expanded) config cache: coi adds the device to the instance itself, and
// the expanded config would be a second Incus call that attach makes even
// when nothing is forwarded.
func warnUnfilteredAgentForward(name string, dev agentDeviceReader) {
	if app.cfg == nil {
		return
	}
	_, relaySock, _, _, err := agentRelayPaths(name, app.cfg.Incus.Project)
	if err != nil {
		return
	}
	cfg, ok := dev.DeviceConfig(session.SSHAgentDeviceName)
	if !ok {
		return // no device: nothing is forwarded
	}
	connect, ok := strings.CutPrefix(cfg["connect"], "unix:")
	if !ok || filepath.Clean(connect) == filepath.Clean(relaySock) {
		return
	}
	fmt.Fprintf(os.Stderr, "Warning: %s's forwarded SSH agent is not filtered (set up by an older coi); restart the container with 'coi shell' or 'coi run' to filter it\n", name)
}

// selectAttachTarget returns the running container names that start with the
// container prefix, and the one `coi attach` without a name attaches to: the
// only such container, or "" when there are none or several.
func selectAttachTarget(names []string) (target string, running []string) {
	prefix := session.GetContainerPrefix()
	for _, name := range names {
		if strings.HasPrefix(name, prefix) {
			running = append(running, name)
		}
	}
	if len(running) == 1 {
		return running[0], running
	}
	return "", running
}

func attachToContainer(mgr container.ContainerManager, containerName string) error {
	// Get TERM with fallback (same as shell command)
	termEnv := terminal.SanitizeTerm(os.Getenv("TERM"))

	// Get workspace path from container's device config
	workspacePath := mgr.GetWorkspacePath()

	// Attach as the container's ACTUAL code UID, not the config-derived one:
	// the tmux socket lives at /tmp/tmux-<uid> of whoever created the
	// session, which config can misstate after remaps or for root-session
	// images (#588 — same resolution as the coi tmux helpers).
	user, err := tmuxExecUser(mgr)
	if err != nil {
		return err
	}
	opts := container.ExecCommandOptions{
		User:        user,
		Cwd:         workspacePath,
		Interactive: true,
	}

	// Use ExecArgs instead of ExecCommand to avoid bash -c wrapper
	// tmux attach needs direct terminal access. TERM is set with env(1) on
	// the argv: it is no secret, and staging it (ExecCommandOptions.Env) would
	// cost an env file push per attach.
	commandArgs := []string{"env", "TERM=" + termEnv, "tmux", "attach", "-t", session.TmuxSessionTarget(containerName)}
	err = mgr.ExecArgs(commandArgs, opts)
	if err != nil {
		errStr := err.Error()
		// Exit status 143 = SIGTERM (128+15), happens when container shuts down
		// Exit status 137 = SIGKILL (128+9), happens on force kill
		// Exit status 130 = SIGINT (128+2), happens on Ctrl+C
		if errStr == "exit status 143" || errStr == "exit status 137" || errStr == "exit status 130" {
			return nil
		}
		// tmux attach failed - likely no session exists
		fmt.Fprintf(os.Stderr, "\nNo tmux session found in container.\n")
		if running, err := mgr.Running(); err == nil && running {
			fmt.Fprintf(os.Stderr, "The container is still running. To get a shell, use:\n")
			fmt.Fprintf(os.Stderr, "  coi attach %s --bash\n", containerName)
		}
		return &ExitCodeError{Code: ExitGeneric}
	}

	return nil
}

func attachToContainerWithBash(containerName string) error {
	// Use container manager for proper user/environment handling
	mgr := container.NewManager(containerName)

	// Get workspace path from container's device config
	workspacePath := mgr.GetWorkspacePath()

	// Execute bash as the container's actual code user (same resolution as
	// tmux attach above — config-derived CodeUID can misstate it, #588)
	user, err := tmuxExecUser(mgr)
	if err != nil {
		return err
	}
	opts := container.ExecCommandOptions{
		User:        user,
		Cwd:         workspacePath,
		Interactive: true,
	}

	_, err = mgr.ExecCommand("exec bash", opts)
	if err != nil {
		// Handle expected exit conditions gracefully
		errStr := err.Error()
		// Exit status 143 = SIGTERM (128+15), happens when container shuts down
		// Exit status 137 = SIGKILL (128+9), happens on force kill
		// Exit status 130 = SIGINT (128+2), happens on Ctrl+C
		if errStr == "exit status 143" || errStr == "exit status 137" || errStr == "exit status 130" {
			return nil
		}
		return fmt.Errorf("failed to attach to container: %w", err)
	}

	return nil
}
