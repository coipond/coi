package cli

import (
	"fmt"
	"os"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// containerProtectCmd enables delete protection on a container.
var containerProtectCmd = &cobra.Command{
	Use:   "protect <name>",
	Short: "Protect a container from deletion",
	Long: `Mark a container delete-protected: Incus refuses its deletion
(security.protection.delete) and coi kill, shutdown, clean and container
delete keep it.

Protection is meant for persistent containers; an ephemeral one is deleted by
Incus on its next stop regardless of the key. Remove protection with
'coi container unprotect'.

Examples:
  coi container protect coi-abc12345-1
`,
	Args: usageArgs(cobra.ExactArgs(1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		return setDeleteProtection(cmd, args[0], true)
	},
}

// containerUnprotectCmd clears delete protection from a container so the
// delete paths may remove it again.
var containerUnprotectCmd = &cobra.Command{
	Use:   "unprotect <name>",
	Short: "Remove delete protection from a container",
	Long: `Clear delete protection from a container so coi kill, shutdown, clean and
container delete can remove it again.

Examples:
  coi container unprotect coi-abc12345-1
`,
	Args: usageArgs(cobra.ExactArgs(1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		return setDeleteProtection(cmd, args[0], false)
	},
}

// setDeleteProtection writes (on) or clears (off) both protection keys on one
// container. Names only by design: a bulk protection change belongs in a
// profile ([container] delete_protection), not in an --all flag here.
func setDeleteProtection(cmd *cobra.Command, name string, on bool) error {
	mgr := container.NewManager(name)
	exists, err := mgr.Exists()
	if err != nil {
		return fmt.Errorf("failed to check if %s exists: %w", name, err)
	}
	if !exists {
		return &ExitCodeError{Code: ExitContainerNotFound, Message: fmt.Sprintf("container %s does not exist", name)}
	}

	ctx := cmd.Context()
	if on {
		if !session.ContainerMarkedPersistent(name) {
			fmt.Fprintf(os.Stderr, "Note: %s is not marked persistent; protection is meant for persistent containers (Incus deletes an ephemeral one on stop regardless). Consider 'coi persist %s' first.\n", name, name)
		}
		if _, err := container.ConfigSetIfChanged(ctx, name, container.ProtectionDeleteConfigKey, "true"); err != nil {
			return fmt.Errorf("failed to set %s: %w", container.ProtectionDeleteConfigKey, err)
		}
		if _, err := container.ConfigSetIfChanged(ctx, name, session.DeleteProtectionConfigKey, "true"); err != nil {
			return fmt.Errorf("failed to set %s: %w", session.DeleteProtectionConfigKey, err)
		}
		fmt.Printf("Delete protection enabled on %s: coi kill, shutdown, clean and container delete now keep it\n", name)
		return nil
	}

	if err := container.ConfigUnsetIfSet(ctx, name, container.ProtectionDeleteConfigKey); err != nil {
		return fmt.Errorf("failed to clear %s: %w", container.ProtectionDeleteConfigKey, err)
	}
	if err := container.ConfigUnsetIfSet(ctx, name, session.DeleteProtectionConfigKey); err != nil {
		return fmt.Errorf("failed to clear %s: %w", session.DeleteProtectionConfigKey, err)
	}
	fmt.Printf("Delete protection removed from %s: coi kill, shutdown, clean and container delete can remove it again\n", name)
	return nil
}
