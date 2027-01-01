package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

var freezeCmd = &cobra.Command{
	Use:   "freeze [container-name]",
	Short: "Freeze (pause) a running container",
	Long: `Freeze a running Coi container: its processes stop at once and keep their
memory state. Use 'coi unfreeze' to resume it.

Without a container name, coi freezes the running container of the current
workspace: the one of slot --slot, or the only running one.

Examples:
  coi freeze coi-abc12345-1    # Freeze a specific container
  coi freeze myproject         # Freeze a container by alias
  coi freeze                   # Freeze this workspace's running container
  coi freeze --slot=2          # Freeze slot 2 of this workspace`,
	Args: usageArgs(cobra.MaximumNArgs(1)),
	RunE: app.freezeCommand,
}

// freezeCommand runs `coi freeze`: it resolves the target (name, alias or
// workspace) and freezes it.
func (a *App) freezeCommand(cmd *cobra.Command, args []string) error {
	if err := validateSlotFlag(a.slot); err != nil {
		return err
	}
	if len(args) == 1 {
		if cmd.Flags().Changed("slot") {
			return &ExitCodeError{Code: ExitUsage, Message: "give a container name or --slot, not both"}
		}
		name := args[0]
		if resolved, err := alias.ResolveAliasForRunning(name); err == nil {
			name = resolved
		} else if !alias.IsContainerName(name) {
			// An existing container outside coi's naming gets the
			// clear refusal from freezeContainer, not "not found".
			if _, listed, lerr := container.ListedStatus(name); lerr != nil || !listed {
				return err
			}
		}
		return freezeContainer(cmd, name)
	}

	// A profile-carried session_name changes which containers this
	// workspace resolves to (see attachCommand).
	if err := a.applyDefaultProfileForOps(cmd); err != nil {
		return err
	}
	name, err := a.workspaceFreezeTarget()
	if err != nil {
		return err
	}
	return freezeContainer(cmd, name)
}

// workspaceFreezeTarget returns the container of the current workspace that
// `coi freeze` without a name freezes: the one of --slot, or else the only
// running one.
func (a *App) workspaceFreezeTarget() (string, error) {
	workspacePath, err := filepath.Abs(a.workspace)
	if err != nil {
		return "", fmt.Errorf("failed to resolve workspace path: %w", err)
	}
	if a.slot > 0 {
		return session.ContainerName(workspacePath, a.sessionName(), a.slot), nil
	}

	sessions, err := session.ListWorkspaceSessions(workspacePath, a.sessionName())
	if err != nil {
		return "", fmt.Errorf("failed to list containers: %w", err)
	}
	statuses, err := container.ListContainerStatuses(session.ContainerPattern())
	if err != nil {
		return "", fmt.Errorf("failed to list containers: %w", err)
	}
	inWorkspace := make(map[string]bool, len(sessions))
	for _, name := range sessions {
		inWorkspace[name] = true
	}
	statuses = slices.DeleteFunc(statuses, func(c container.ContainerStatus) bool { return !inWorkspace[c.Name] })
	running, err := container.RunningNames(statuses)
	if err != nil {
		return "", fmt.Errorf("failed to list containers: %w", err)
	}
	switch len(running) {
	case 0:
		return "", container.SentinelError(container.ErrContainerNotFound,
			fmt.Sprintf("no running container for workspace %s - give a container name (see 'coi list')", workspacePath))
	case 1:
		return running[0], nil
	}
	sort.Strings(running)
	return "", &ExitCodeError{Code: ExitUsage, Message: fmt.Sprintf(
		"workspace %s has %d running containers - pick one with --slot or a container name:\n  %s",
		workspacePath, len(running), strings.Join(running, "\n  "))}
}

// freezeContainer pauses the running coi container name and records "user"
// as the reason.
func freezeContainer(cmd *cobra.Command, name string) error {
	if !isCoiContainerName(name) {
		return fmt.Errorf("%s is not a Coi container (its name does not start with %q)", name, session.GetContainerPrefix())
	}
	defer container.LockFreeze(cmd.Context(), name)()
	status, listed, err := container.ListedStatus(name)
	if err != nil {
		return fmt.Errorf("failed to check container %s: %w", name, err)
	}
	if !listed {
		return container.SentinelError(container.ErrContainerNotFound, fmt.Sprintf("container %s not found", name))
	}
	if container.StatusIsFrozen(status) {
		return fmt.Errorf("container %s is already frozen", name)
	}
	if !container.StatusIsRunning(status) {
		return fmt.Errorf("container %s is not running (status: %s)", name, status)
	}

	if _, err := container.IncusOutput("pause", name); err != nil {
		return fmt.Errorf("failed to freeze container: %w", err)
	}
	// The pause already holds; a failed write must not fail it.
	if err := container.SetStateReason(cmd.Context(), name, container.StateReasonUser); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Failed to record the freeze reason of %s: %v\n", name, err)
	}

	fmt.Fprintf(os.Stderr, "Froze container: %s (resume with: coi unfreeze %s)\n", name, name)
	return nil
}
