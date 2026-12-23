package session

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/limits"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/network"
)

// ConfigureOptions contains options for configuring a running container.
// This applies post-boot settings (network, SSH, timezone, security, etc.)
// without managing container lifecycle. Designed for programmatic use by
// orchestrators like coi-pond that manage their own container lifecycle.
type ConfigureOptions struct {
	ContainerName string // Required: name of a running container
	WorkspacePath string // Host workspace path (for security protection context)

	// Features to apply (all optional)
	NetworkConfig               *config.NetworkConfig // Network isolation mode and rules
	LimitsConfig                *config.LimitsConfig  // Runtime limits (max_duration, max_processes); Network.Egress, when set, is checked against the running instance's eth0 limits.egress (a mismatch is refused), never applied
	ForwardSSH                  bool                  // Forward host SSH agent into container
	Timezone                    string                // IANA timezone name (e.g., "Europe/Warsaw"), empty = UTC
	ToolName                    string                // "claude" triggers managed settings injection
	PermissionMode              string                // Tool permission mode: "bypass" (default) or "interactive"; "interactive" skips Claude auto-mode suppression (#764)
	GitGuard                    bool                  // Set git user.useConfigOnly=true
	GitIdentity                 GitIdentity           // Optional pre-resolved identity to configure when GitGuard is true
	GitStripAttribution         bool                  // Install the AI-attribution strip hook (#788)
	GitStripAttributionPatterns []string              // Override default strip patterns (grep -E, per line)
	GitProtectedBranches        []string              // [git] protected_branches (resolved): pre-commit/pre-push guard set; empty = off

	Logger func(string)
}

// ConfigureResult contains the results of configuring a container.
type ConfigureResult struct {
	SSHAgentSocketPath string `json:"ssh_agent_socket_path,omitempty"`
	Timezone           string `json:"timezone,omitempty"`
	NetworkApplied     string `json:"network_applied,omitempty"`
	HomeDir            string `json:"home_dir"`

	// NetworkManager owns the rules and the allowlist refresher (see
	// ConfigureContainer for the caller's duties).
	NetworkManager *network.Manager `json:"-"`
}

// ConfigureContainer applies post-boot settings to a running container.
// It reuses the same logic as session.Setup() but operates on an already-running
// container, allowing orchestrators to manage container lifecycle independently
// while still leveraging coi's network isolation, SSH forwarding, timezone,
// git identity guard, and managed settings features.
//
// With opts.NetworkConfig set, the network policy is applied before anything
// runs in the container. The caller:
//   - sets the eth0 anti-spoofing keys before it starts the container in
//     restricted or allowlist mode (container.EnableNICSecurity); without
//     them this call fails and applies no network policy;
//   - installs network.ApplyBootBlockRule right after it starts the container
//     (this call lifts it once the policy is in place; coi cannot close the
//     window between the caller's start and this call);
//   - runs ConfigureResult.NetworkManager.Teardown before it deletes the
//     container, or the rules stay until coi clean --orphans. The allowlist
//     refresher stops with ctx; allowlist addresses are then pinned.
func ConfigureContainer(ctx context.Context, opts ConfigureOptions) (*ConfigureResult, error) {
	if opts.ContainerName == "" {
		return nil, fmt.Errorf("container name is required")
	}

	if opts.Logger == nil {
		opts.Logger = func(msg string) {
			fmt.Fprintf(os.Stderr, "[configure] %s\n", msg)
		}
	}

	mgr := container.NewManager(opts.ContainerName)

	// Verify container is running
	running, err := mgr.Running()
	if err != nil {
		return nil, fmt.Errorf("failed to check container status: %w", err)
	}
	if !running {
		return nil, fmt.Errorf("container %s is not running", opts.ContainerName)
	}

	// A caller that passes an egress limit must not be told "configured"
	// while the instance runs without it: the cap is only checked here, coi
	// does not change a running instance's NIC. No limit passed, no check.
	if rate := EgressRate(opts.LimitsConfig); rate.Rate != "" {
		if err := ValidateEgressRate(rate.Rate); err != nil {
			return nil, err
		}
		if err := RefuseNICEgressLimitMismatch(opts.ContainerName, rate, configureEgressRemedy(opts.ContainerName)); err != nil {
			return nil, err
		}
	}

	// 1. Network isolation first, so every exec below (the code user probe
	// included) runs under the policy. Every mode, open included: open mode
	// replaces a previous session's rules with its accept rule.
	var networkManager *network.Manager
	var networkApplied string
	if opts.NetworkConfig != nil && opts.NetworkConfig.Mode != "" {
		if err := RefuseMissingNICSecurity(opts.ContainerName, opts.NetworkConfig.Mode,
			configureNICSecurityRemedy(opts.ContainerName)); err != nil {
			return nil, err
		}

		// Ensure bridge is in trusted zone before applying network rules
		if changed, bridgeName, err := network.EnsureContainerBridgeInTrustedZone(opts.ContainerName); err != nil {
			opts.Logger(fmt.Sprintf("Warning: could not ensure bridge forwarding rules: %v", err))
		} else if changed {
			opts.Logger(fmt.Sprintf("Added iptables FORWARD rules for %s", bridgeName))
		}

		nm := network.NewManager(opts.NetworkConfig, logger.NewDiscard())
		if err := nm.SetupForContainer(ctx, opts.ContainerName); err != nil {
			return nil, fmt.Errorf("failed to setup network isolation: %w", err)
		}
		networkManager = nm
		networkApplied = string(opts.NetworkConfig.Mode)
		opts.Logger(fmt.Sprintf("Network isolation applied: %s", opts.NetworkConfig.Mode))
		for _, w := range network.AllowlistPrivateWarnings(opts.NetworkConfig) {
			opts.Logger(w)
		}
	}

	// Detect code user to determine home directory
	hasCodeUser, err := DetectCodeUser(mgr, container.CodeUser)
	if err != nil {
		return nil, fmt.Errorf("probe container for %s user: %w", container.CodeUser, err)
	}

	homeDir := "/root"
	if hasCodeUser {
		homeDir = "/home/" + container.CodeUser
	}

	result := &ConfigureResult{
		HomeDir:        homeDir,
		NetworkApplied: networkApplied,
		NetworkManager: networkManager,
	}

	// 2. SSH agent forwarding
	if opts.ForwardSSH {
		socketPath, err := SetupSSHAgentForwarding(mgr, opts.ContainerName, opts.Logger)
		if err != nil {
			opts.Logger(fmt.Sprintf("Warning: SSH agent forwarding failed: %v", err))
		} else if socketPath != "" {
			result.SSHAgentSocketPath = socketPath
		}
	}

	// 3. Git identity guard
	if opts.GitGuard {
		SetupGitIdentityGuard(mgr, homeDir, opts.Logger)
		SetupGitIdentity(mgr, homeDir, opts.GitIdentity, opts.Logger)
	}

	// 3.1. AI-attribution strip hook (#788) + branch guard (protected_branches):
	// global commit-msg strip and/or pre-commit/pre-push guard. Installed whenever
	// either is active.
	if opts.GitStripAttribution || len(opts.GitProtectedBranches) > 0 {
		// coi-pond lightweight path: strip/guard only (no [git] readonly branch
		// here, so identity is not locked/enforced — a pre-existing gap, out of
		// scope).
		SetupGitHooks(mgr, homeDir, opts.GitIdentity, opts.GitStripAttribution, opts.GitStripAttributionPatterns, false, true, opts.GitProtectedBranches, opts.Logger)
	}

	// 4. Claude managed settings: auto-mode suppression (skipped under
	// interactive mode — #764) + empty commit/PR attribution when attribution
	// stripping is on (#788). No-op for other tools / nothing enabled.
	if opts.ToolName == "claude" {
		SetupClaudeManagedSettings(mgr,
			shouldSuppressClaudeAutoMode(opts.ToolName, opts.PermissionMode),
			opts.GitStripAttribution, opts.Logger)
	}

	// 5. Timezone
	result.Timezone = opts.Timezone
	if opts.Timezone != "" {
		opts.Logger(fmt.Sprintf("Setting timezone to %s...", opts.Timezone))
		tzCmd := timezoneCmd(opts.Timezone)
		if _, err := mgr.ExecCommand(tzCmd, container.ExecCommandOptions{Capture: true}); err != nil {
			opts.Logger(fmt.Sprintf("Warning: Failed to set timezone: %v", err))
		}
	}

	// 6. Mise trust for workspace
	if opts.WorkspacePath != "" {
		containerWorkspacePath := mgr.GetWorkspacePath()
		if containerWorkspacePath == "" {
			containerWorkspacePath = "/workspace"
		}
		SetupMiseTrust(mgr, containerWorkspacePath, opts.Logger)
	}

	// 7. Runtime limits (timeout monitor, max_processes)
	// Note: CPU/memory/disk limits must be applied before container start via
	// coi container launch flags. Only runtime limits can be applied post-boot.
	if opts.LimitsConfig != nil {
		if config.IntVal(opts.LimitsConfig.Runtime.MaxProcesses) != 0 {
			applyOpts := limits.ApplyOptions{
				ContainerName: opts.ContainerName,
				Runtime: limits.RuntimeLimits{
					MaxProcesses: config.IntVal(opts.LimitsConfig.Runtime.MaxProcesses),
				},
			}
			if err := limits.ApplyResourceLimits(applyOpts); err != nil {
				opts.Logger(fmt.Sprintf("Warning: Failed to apply runtime limits: %v", err))
			}
		}
		// Note: MaxDuration timeout monitor is not started here because it requires
		// a long-running process. The caller should manage session timeouts.
	}

	opts.Logger("Container configuration complete!")
	return result, nil
}

// ConfigureResultJSON returns the result as a JSON string for CLI output.
func ConfigureResultJSON(result *ConfigureResult) (string, error) {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal result: %w", err)
	}
	return string(data), nil
}

// configureEgressRemedy is the RefuseNICEgressLimitMismatch remedy for an
// instance whose lifecycle the caller owns: coi never changes its cap.
func configureEgressRemedy(containerName string) string {
	return fmt.Sprintf("stop it and set the cap on it (incus config device override %s eth0 limits.egress=<rate>) before it starts", containerName)
}
