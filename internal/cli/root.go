// Package cli implements the coi command-line interface: the cobra command
// tree and the logic behind each subcommand.
package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/timing"
	"github.com/spf13/cobra"
)

// Version is the current version of coi (injected via ldflags at build time)
var Version = "dev"

// rootVersionTemplate is the text/template cobra renders for `coi --version`.
// It mirrors the first line the `coi version` subcommand prints so both surfaces
// agree; {{.Version}} is rootCmd.Version, which is normalizeVersion(Version).
const rootVersionTemplate = "Coi (Code on Incus) v{{.Version}}\n"

// App holds the shared CLI state that is populated from persistent flags and
// config loading in PersistentPreRunE. Grouping this in a struct rather than
// package-level vars makes it easier to construct an isolated instance in
// tests and clears the path toward a multi-session daemon model.
type App struct {
	workspace       string
	slot            int
	persistent      bool // config-driven: [container] persistent (no CLI flag)
	resume          string
	continueSession string
	profile         string
	// profileFromDefault is set when profile came only from [defaults]
	// profile; such a profile is not saved into the alias registry.
	profileFromDefault bool
	// profileFromResume is set when profile came only from the resumed
	// session's metadata; a later resume re-derives it, so printed resume
	// commands leave it out.
	profileFromResume bool
	cfg               *config.Config
	// warnedDomains holds the sources whose unapproved allowed_domains
	// warning was printed, so a command that gates twice warns once.
	warnedDomains map[string]bool
}

// sessionName returns the resolved [container] session_name — the identity-key
// override for every workspace→container derivation (empty = key by path).
func (a *App) sessionName() string {
	if a.cfg == nil {
		return ""
	}
	return a.cfg.Container.SessionName
}

// hardeningPolicy builds the container-level kernel-surface policy from
// [container] docker and [security] reduce_kernel_surface. It passes the raw
// flags; the precedence ("reduce_kernel_surface wins") is resolved in exactly
// one place, HardeningPolicy.DockerEnabled.
func (a *App) hardeningPolicy() container.HardeningPolicy {
	if a.cfg == nil {
		return container.DefaultHardeningPolicy()
	}
	return container.HardeningPolicy{
		Docker:                    a.cfg.Container.IsDockerEnabled(),
		ReduceKernelSurface:       a.cfg.Security.IsReduceKernelSurfaceEnabled(),
		ReduceKernelSurfaceStrict: a.cfg.Security.IsReduceKernelSurfaceStrictEnabled(),
		NoSudo:                    !a.cfg.Security.IsPasswordlessSudoEnabled(),
	}
}

// warnDockerHardeningConflict surfaces an explicit `[container] docker = true`
// being overridden by kernel-surface hardening (security wins; nesting is part
// of the surface being reduced). The message names whichever flag the user
// actually set — reduce_kernel_surface_strict implies the base tier, so when
// only the strict flag is on, pointing at reduce_kernel_surface would name a
// setting absent from their config. [security] passwordless_sudo = false
// overrides it too (the docker socket is root).
func warnDockerHardeningConflict(cfg *config.Config) {
	if cfg == nil || cfg.Container.Docker == nil || !*cfg.Container.Docker {
		return
	}
	var setting string
	switch {
	case cfg.Security.IsReduceKernelSurfaceBaseEnabled():
		setting = "reduce_kernel_surface = true"
	case cfg.Security.IsReduceKernelSurfaceEnabled():
		setting = "reduce_kernel_surface_strict = true"
	case !cfg.Security.IsPasswordlessSudoEnabled():
		setting = "passwordless_sudo = false"
	default:
		return
	}
	fmt.Fprintf(os.Stderr,
		"Warning: [security] %s disables Docker support; ignoring [container] docker = true\n", setting)
}

// applyDefaultProfileForOps applies the [defaults] profile fallback for
// OPERATIONAL commands (attach, monitor, snapshot, container launch/start) so
// a profile-carried session_name — the documented placement — resolves the
// same container identity the launch used. Unlike the session commands'
// fallback, an unknown profile name is ignored with a warning rather than
// fatal: per #607, operational commands must keep working on a typo (they are
// the recovery tools). A default profile that fails to load is an error: it
// may set the network mode or Incus project. The same suppression rules apply:
// an explicit --profile (or alias/resume-applied profile) means the fallback
// never applies, exactly as at launch. A session launched with a
// session_name-carrying profile selected by --profile or an alias needs the
// same flag repeated on the operational command.
func (a *App) applyDefaultProfileForOps(cmd *cobra.Command) error {
	if _, err := a.applyDefaultProfileFallback(cmd); err != nil {
		var cfgErr *config.ConfigError
		if errors.As(err, &cfgErr) {
			return err
		}
		fmt.Fprintf(os.Stderr, "Warning: %v (continuing without the default profile)\n", err)
	}
	return nil
}

// app is the singleton used by the cobra command tree. Execute() resets it to
// a zero value on each call so tests that invoke Execute() multiple times
// start with clean state (cobra re-parses flags, PersistentPreRunE reloads
// the config).
var app = &App{}

// rootCmd represents the base command
var rootCmd = &cobra.Command{
	Use:   "coi",
	Short: "Coi (Code on Incus) - Run AI coding tools in isolated Incus containers",
	Long: `Coi (Code on Incus) is a CLI tool for running AI coding assistants in Incus containers
with session persistence, workspace isolation, and multi-slot support.

By default runs Claude Code. Other tools can be configured via the tool.name config option.

Examples:
  coi                          # Start interactive AI coding session (same as 'coi shell' with no arguments)
  coi shell --slot 2           # Use specific slot
  coi run -- npm test          # Run a command in the sandbox
  coi run                      # Run the workspace run script (coi-run)
  coi build                    # Build coi image
  coi image list               # List available images
  coi list                     # List active sessions
`,
	Version: normalizeVersion(Version),
	// When called without subcommand, run shell command
	RunE: func(cmd *cobra.Command, args []string) error {
		// Execute shell command with the same args
		return shellCmd.RunE(cmd, args)
	},
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Silence usage output for errors from this hook (config load) and
		// RunE. Setting this here rather than globally means cobra still
		// prints usage for arg/flag validation errors, which fire before this
		// hook.
		cmd.SilenceUsage = true

		// A parent command that only dispatches to subcommands, run with no
		// subcommand, just prints help. Skip the config load and the incus-group
		// re-exec so a broken config or a pending group change cannot hide that
		// help. Only commands marked by makeDispatchOnlyParent qualify: a parent
		// that does real work on a bare invocation (e.g. `coi update`, which also
		// has subcommands) is not marked and runs the full pre-run.
		if cmd.Annotations[dispatchOnlyAnnotation] == "true" {
			return nil
		}

		// Frictionless post-install: if the user was just added to incus-admin
		// (in /etc/group) but this session hasn't activated it yet, transparently
		// re-exec via sudo so incus works without a logout/login. No-op unless
		// that exact state holds and passwordless sudo is available. Skipped for
		// commands that don't need Incus or must observe the real session state
		// (e.g. `coi health` diagnoses the stale-group condition; completion must
		// never fork a sudo). When the re-exec runs, this process waits for it
		// and exits with its status.
		// Startup cost before any instrumented work (runtime init, flag
		// parsing), and the pre-run steps below, under COI_TIMING_DEBUG.
		timing.SinceStart(timing.CatStep, "startup (until pre-run)")
		if commandUsesIncusGroup(cmd.Name()) {
			stop := timing.Start(timing.CatStep, "incus-admin group check")
			container.MaybeReexecUnderIncusGroup()
			stop()
		}

		// Load config. Most commands use at most one profile, so they read
		// only the profiles they apply; noProfileCommands read none. A
		// requested --profile is read here so that an invalid one fails like
		// the rest of the config.
		var err error
		stopLoad := timing.Start(timing.CatStep, "config load")
		switch {
		case commandNeedsAllProfiles(cmd):
			app.cfg, err = config.Load()
		case app.profile == "" && commandNeedsNoProfile(cmd):
			app.cfg, err = config.LoadWithoutProfiles()
		default:
			app.cfg, err = config.LoadOnDemand()
			if err == nil && app.profile != "" {
				_, err = app.cfg.LookupProfile(app.profile)
			}
		}
		stopLoad()
		if err != nil {
			// Allow health command to run with defaults even if config is broken
			if cmd.Name() == "health" {
				app.cfg = config.GetDefaultConfig()
			} else {
				return fmt.Errorf("failed to load config: %w", err)
			}
		}

		// Apply profile if specified
		if app.profile != "" {
			if err := app.cfg.ApplyProfile(app.profile); err != nil {
				return err
			}
		}

		// A misconfigured [defaults] profile is caught where it is applied
		// (applyDefaultProfileFallback), not here: this hook runs for EVERY
		// command, so failing here would break unrelated operational commands
		// (coi list/kill/clean/…) on a typo — including the very commands used
		// to recover — even though they never apply a profile (#607 follow-up).

		// Apply Incus configuration from config file
		container.Configure(app.cfg.Incus.Project, app.cfg.Incus.CodeUser, app.cfg.Incus.CodeUID)

		// Honor [network] use_sudo process-wide so every network sudo entry point
		// (nft probe, iptables fallback, boot block, health/build/clean) behaves
		// as if passwordless sudo were unavailable when disabled.
		network.SetSudoAllowed(app.cfg.Network.SudoAllowed())

		// Persistence is config-driven ([container] persistent, settable per
		// profile) — the former --persistent flag was removed.
		app.persistent = app.cfg.Container.IsPersistentEnabled()

		return nil
	},
}

// allProfilesCommands are the top-level commands that list or check every
// profile, so they load all of them up front.
var allProfilesCommands = map[string]bool{
	"build":    true,
	"clean":    true,
	"health":   true,
	"profile":  true,
	"validate": true,
}

// noProfileCommands are the commands that never apply a profile, not even the
// [defaults] one, so without --profile they read no profile
// (config.LoadWithoutProfiles). They are thin wrappers around one incus call,
// run many times per container by orchestrators.
var noProfileCommands = map[string]bool{
	"coi container exec":    true,
	"coi container exists":  true,
	"coi container running": true,
	"coi container stop":    true,
	"coi container delete":  true,
	"coi container list":    true,
	"coi container info":    true,
	"coi container mount":   true,
	"coi file push":         true,
	"coi file pull":         true,
	"coi kill":              true,
}

// commandNeedsNoProfile reports whether cmd is in noProfileCommands.
func commandNeedsNoProfile(cmd *cobra.Command) bool {
	return noProfileCommands[cmd.CommandPath()]
}

// commandNeedsAllProfiles reports whether cmd is, or is under, a command in
// allProfilesCommands.
func commandNeedsAllProfiles(cmd *cobra.Command) bool {
	for c := cmd; c.HasParent(); c = c.Parent() {
		if !c.Parent().HasParent() {
			return allProfilesCommands[c.Name()]
		}
	}
	return false
}

// commandUsesIncusGroup reports whether a command should trigger the
// incus-admin group re-exec (MaybeReexecUnderIncusGroup). It excludes commands
// that either don't touch Incus or must observe the real session state:
//   - completion / __complete: must never fork a sudo (breaks shell completion)
//   - health: diagnoses the stale-group condition, so it must see it, not hide it
//   - version / help: no Incus access
//
// Everything else (shell, build, run, list, kill, clean, attach, images, …)
// benefits from a transparent re-exec when the group isn't active yet.
func commandUsesIncusGroup(name string) bool {
	switch name {
	case "completion", "__complete", "__completeNoDesc", "health", "version", "help":
		return false
	default:
		return true
	}
}

// applyDefaultProfileFallback applies [defaults] profile as the lowest-priority
// source of a profile (#607): it takes effect only when the user selected no
// profile by any other means — no --profile flag, no alias-saved profile, and
// no resume-remembered profile. a.profile being empty is the signal that
// nothing else claimed it (the explicit/alias/resume paths all set it when they
// apply), so this applies at most once and can never stack on top of another
// profile.
//
// It returns whether it applied a profile so the caller can recompute
// a.persistent for its own context — the profile may set [container] persistent,
// but the caller decides how that reconciles with session-resume metadata, which
// this helper cannot see.
func (a *App) applyDefaultProfileFallback(cmd *cobra.Command) (bool, error) {
	name, err := a.defaultProfileFallbackName(cmd)
	if err != nil || name == "" {
		return false, err
	}
	if err := a.cfg.ApplyProfile(name); err != nil {
		return false, err
	}
	a.profile = name
	a.profileFromDefault = true
	// The profile may change [incus] identity; mirror the reconfigure the
	// explicit --profile and alias/resume paths do.
	container.Configure(a.cfg.Incus.Project, a.cfg.Incus.CodeUser, a.cfg.Incus.CodeUID)
	return true, nil
}

// defaultsProfileName returns the [defaults] profile name in cfg, validated to
// name a known profile, or "" when none is set. A name that resolves to no
// known profile is reported with an actionable message rather than
// ApplyProfile's terser wording.
func defaultsProfileName(cfg *config.Config) (string, error) {
	name := cfg.Defaults.Profile
	if name == "" {
		return "", nil
	}
	p, err := cfg.LookupProfile(name)
	if err != nil {
		return "", fmt.Errorf("failed to load config: %w", err)
	}
	if p == nil {
		return "", fmt.Errorf(
			"[defaults] profile = %q does not name a known profile; "+
				"run 'coi profile list' to see available profiles", name)
	}
	return name, nil
}

// defaultProfileFallbackName returns the [defaults] profile that
// applyDefaultProfileFallback would apply, or "" when another source already
// chose a profile or none is configured. It applies nothing.
//
// This is the single guard for a misconfigured [defaults] profile: it runs only
// for the commands that consume the default profile (coi shell/run, directly or
// through applyDefaultProfileFallback), before any container work, so a typo
// fails those sessions fast without breaking unrelated commands.
func (a *App) defaultProfileFallbackName(cmd *cobra.Command) (string, error) {
	if a.profile != "" || cmd.Flags().Changed("profile") {
		return "", nil
	}
	return defaultsProfileName(a.cfg)
}

// Execute runs the root command
func Execute() error {
	// Reset app state so that repeated calls (e.g. in tests) start clean.
	// Cobra re-parses flags on every Execute, so flag-bound fields are
	// repopulated correctly from the fresh zero value.
	*app = App{}

	// Deferred here rather than inside a command so the report covers the whole
	// invocation, teardowns included (a run pipeline tears down in its own
	// defers, which fire before this one). No-op unless COI_TIMING_DEBUG is set.
	defer timing.Report(os.Stderr)

	return rootCmd.Execute()
}

func init() {
	// Keep `coi --version` (cobra's version flag) consistent with the `coi
	// version` subcommand: same "Coi (Code on Incus) v<semver>" line, and the
	// version already normalized (rootCmd.Version above) so a stray/doubled 'v'
	// from a mis-tagged build can't leak here either.
	rootCmd.SetVersionTemplate(rootVersionTemplate)

	// Global flags available to all commands.
	// Anything config-shaped goes via config/profiles, not flags.
	rootCmd.PersistentFlags().StringVarP(&app.workspace, "workspace", "w", ".", "Workspace directory to mount")
	rootCmd.PersistentFlags().IntVar(&app.slot, "slot", 0, "Slot number for parallel sessions (0 = auto-allocate)")
	rootCmd.PersistentFlags().StringVar(&app.resume, "resume", "", "Resume from session ID (omit value to auto-detect)")
	rootCmd.PersistentFlags().Lookup("resume").NoOptDefVal = "auto"
	rootCmd.PersistentFlags().StringVar(&app.continueSession, "continue", "", "Alias for --resume")
	rootCmd.PersistentFlags().Lookup("continue").NoOptDefVal = "auto"
	rootCmd.PersistentFlags().StringVar(&app.profile, "profile", "", "Use named profile")

	// Prevent cobra from double-printing errors — main.go handles error output.
	rootCmd.SilenceErrors = true

	// Add subcommands
	rootCmd.AddCommand(runCmd)
	rootCmd.AddCommand(shellCmd)
	rootCmd.AddCommand(listCmd)
	rootCmd.AddCommand(infoCmd)
	rootCmd.AddCommand(buildCmd)
	rootCmd.AddCommand(imageCmd)     // coi image <subcommand>
	rootCmd.AddCommand(containerCmd) // New: coi container <subcommand>
	rootCmd.AddCommand(fileCmd)      // New: coi file <subcommand>
	rootCmd.AddCommand(cleanCmd)
	rootCmd.AddCommand(dfCmd)
	rootCmd.AddCommand(killCmd)
	rootCmd.AddCommand(hostsCmd) // coi hosts <add|list|remove> (#605)
	rootCmd.AddCommand(persistCmd)
	rootCmd.AddCommand(tmuxCmd)
	rootCmd.AddCommand(toolCmd) // coi tool <spec> (#751)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(healthCmd)
	rootCmd.AddCommand(snapshotCmd)
	rootCmd.AddCommand(freezeCmd)
	rootCmd.AddCommand(unfreezeCmd)
	rootCmd.AddCommand(updateCmd)
	rootCmd.AddCommand(profileCmd)
	rootCmd.AddCommand(schemaCmd)
	rootCmd.AddCommand(trustCmd)
	rootCmd.AddCommand(untrustCmd)
	rootCmd.AddCommand(validateCmd)
	rootCmd.AddCommand(attachCmd)
	rootCmd.AddCommand(shutdownCmd)
	rootCmd.AddCommand(monitorCmd)
	rootCmd.AddCommand(topCmd)
	rootCmd.AddCommand(superviseCmd)  // hidden: runs a shell session's monitoring, runtime limit and secret_paths watch
	rootCmd.AddCommand(agentRelayCmd) // hidden: forwards SSH agent listing, signing and session binds to a container

	// cobra's own completion commands validate their arguments too: added here
	// rather than at Execute so their errors exit ExitUsage as well.
	rootCmd.InitDefaultCompletionCmd()
	if completionCmd, _, err := rootCmd.Find([]string{"completion"}); err == nil {
		for _, cmd := range append(completionCmd.Commands(), completionCmd) {
			if cmd.Args != nil {
				cmd.Args = usageArgs(cmd.Args)
			}
		}
	}
	// cobra's help command takes a command path ("coi help container exec"),
	// so it accepts any number of arguments; set it explicitly so every
	// runnable command in the tree declares its Args.
	rootCmd.InitDefaultHelpCmd()
	if helpCmd, _, err := rootCmd.Find([]string{"help"}); err == nil {
		helpCmd.Args = cobra.ArbitraryArgs
	}

	// Make every parent that only dispatches to subcommands reject an unknown
	// subcommand. Listed explicitly rather than detected by walking: a parent's
	// subcommands are registered in its own file's init(), which runs after this
	// one. TestAllDispatchOnlyParentsRejectUnknownSubcommand walks the finished
	// tree and fails if a dispatch-only parent is added without being listed.
	for _, g := range []*cobra.Command{
		containerCmd, fileCmd, hostsCmd, imageCmd, profileCmd, schemaCmd,
		snapshotCmd, tmuxCmd, toolCmd, validateCmd,
	} {
		makeDispatchOnlyParent(g)
	}
	if completionCmd, _, err := rootCmd.Find([]string{"completion"}); err == nil {
		makeDispatchOnlyParent(completionCmd)
	}
}

// dispatchOnlyAnnotation marks a parent that only dispatches to subcommands;
// PersistentPreRunE uses it to skip the config load for a bare invocation.
const dispatchOnlyAnnotation = "coi/dispatch-only"

// makeDispatchOnlyParent makes a parent that only dispatches to subcommands
// reject an unknown subcommand as a usage error and skip the config load when
// run bare.
func makeDispatchOnlyParent(cmd *cobra.Command) {
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[dispatchOnlyAnnotation] = "true"
	cmd.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
	cmd.Args = unknownSubcommandArgs
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Args:  usageArgs(cobra.NoArgs),
	RunE: func(cmd *cobra.Command, args []string) error {
		format, _ := cmd.Flags().GetString("format")
		applyJSONFormatAlias(cmd, &format)
		if format != "text" && format != "json" {
			return &ExitCodeError{Code: 2, Message: fmt.Sprintf("invalid format %q: must be 'text' or 'json'", format)}
		}
		if format == "json" {
			fmt.Printf(`{"version":%q,"url":"https://github.com/coipond/coi"}`+"\n", "v"+normalizeVersion(Version))
			return nil
		}
		fmt.Printf("Coi (Code on Incus) v%s\n", normalizeVersion(Version))
		fmt.Println("https://github.com/coipond/coi")
		return nil
	},
}

func init() {
	versionCmd.Flags().String("format", "text", "Output format: text or json")
	versionCmd.Flags().Bool("json", false, "Alias for --format json")
}
