package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/nftmonitor"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/terminal"
	"github.com/coipond/coi/internal/timing"
	"github.com/coipond/coi/internal/tool"
	"github.com/coipond/coi/internal/vmhost"
	"github.com/spf13/cobra"
)

var (
	noTool        bool
	background    bool
	containerName string
	grantsJSON    bool
)

var shellCmd = &cobra.Command{
	Use:   "shell [alias]",
	Short: "Start an interactive AI coding session",
	Long: `Start an interactive AI coding session in a container.

By default, runs Claude Code. Other tools can be configured via the tool.name config option.

Sessions run in tmux by default for monitoring and detach/reattach support.
Set [shell.tmux] enabled = false in config (or a profile) to run without tmux
(direct mode) — like all config-shaped settings, this has no CLI flag.

Tmux mode (default):
  - Interactive: Automatically attaches to tmux session
  - Background: Runs detached, use 'coi tmux capture' to view output
  - Detach anytime: Ctrl+B d (session keeps running)
  - Reattach: Run 'coi shell' again in same workspace

An optional alias argument launches a session from the registered alias's workspace
and profile, from any directory. Register an alias with [container] alias = "name"
in .coi/config.toml.

Examples:
  coi shell                         # Interactive session in tmux
  coi shell myproject               # Launch session using alias (from any directory)
  coi shell --profile opencode      # Tool/behavior via a profile ([tool] name = "opencode")
  coi shell --background            # Run in background (detached, tmux only)
  coi shell --resume                # Resume latest session (auto)
  coi shell --resume=<session-id>   # Resume specific session (note: = is required)
  coi shell --continue=<session-id> # Same as --resume (alias)
  coi shell --slot 2                # Use specific slot
  coi shell --background --no-tool  # Set up the container, run bash instead of the tool
  coi shell --background --json     # Effective grants as one JSON line on stderr
`,
	Args: usageArgs(cobra.MaximumNArgs(1)),
	RunE: app.shellCommand,
}

func init() {
	shellCmd.Flags().BoolVar(&noTool, "no-tool", false, "Set up the container as usual but run bash instead of the AI tool")
	shellCmd.Flags().BoolVar(&noTool, "debug", false, "Same as --no-tool")
	shellCmd.Flags().BoolVar(&background, "background", false, "Run AI tool in background tmux session (detached)")
	shellCmd.Flags().StringVar(&containerName, "container", "", "Use existing container (for testing)")
	shellCmd.Flags().BoolVar(&grantsJSON, "json", false, "Print the effective grants report as one JSON line on stderr instead of text (names only, never values)")
}

func (a *App) shellCommand(cmd *cobra.Command, args []string) error {
	s := &shellState{}
	// A stop ends the attach with an error that depends on the Incus
	// version, so the restart does not look at err.
	if err := a.runShellPipeline(cmd, args, s); !s.restartAtMaxDuration {
		return err
	}
	return restartShellSession(s)
}

// runShellPipeline runs one shell session, teardown included.
func (a *App) runShellPipeline(cmd *cobra.Command, args []string, s *shellState) error {
	// Create a context that is cancelled on SIGINT/SIGTERM so session.Setup
	// can abort container provisioning on Ctrl+C and tear down the container
	// it started instead of leaving orphaned containers.
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(args) > 0 {
		s.aliasArg = args[0]
	}

	timing.SinceStart(timing.CatStep, "startup (until shell pipeline)")
	pipeline := &session.Pipeline{}
	defer pipeline.Teardown()

	return runPipelineWithSignals(ctx, pipeline,
		a.resolveWorkspacePhase(cmd, s),
		a.validateEnvPhase(cmd, s),
		a.configureSessionPhase(cmd, s),
		a.setupContainerPhase(s),
		a.startMonitoringPhase(s),
		a.runToolPhase(s),
	)
}

// permissionModeWarning prints the unknown permission_mode warning once:
// a command can call getConfiguredTool more than once.
var permissionModeWarning sync.Once

// getConfiguredTool returns the tool to use based on config
func getConfiguredTool(cfg *config.Config) (tool.Tool, error) {
	toolName := cfg.Tool.Name
	if toolName == "" {
		toolName = "claude" // Default to claude if not configured
	}

	t, err := tool.Get(toolName)
	if err != nil {
		return nil, fmt.Errorf("failed to get tool '%s': %w", toolName, err)
	}

	// Model/effort knobs live in per-tool config sections ([tool.claude],
	// [tool.codex]) so one tool's settings never leak into another. Tools
	// without a section here simply get no model/effort applied.
	var model, effortLevel string
	switch t.Name() {
	case "claude":
		model, effortLevel = cfg.Tool.Claude.Model, cfg.Tool.Claude.EffortLevel
	case "codex":
		model, effortLevel = cfg.Tool.Codex.Model, cfg.Tool.Codex.ReasoningEffort
		// Codex values travel as launch flags through a shell command string
		// (unlike Claude's env delivery), and the [tool] section is mergeable
		// from project-scope config — reject unsafe values loudly here; the
		// setters below would silently drop them otherwise.
		if err := tool.ValidateCodexFlagValue("model", model); err != nil {
			return nil, err
		}
		if err := tool.ValidateCodexFlagValue("reasoning_effort", effortLevel); err != nil {
			return nil, err
		}
	}

	// Set effort level if the tool supports it. If not configured, the tool
	// uses its own default (Claude: user controls interactively).
	if twel, ok := t.(tool.ToolWithEffortLevel); ok {
		if effortLevel != "" {
			twel.SetEffortLevel(effortLevel)
		}
	}

	// Set model if the tool supports it. Delivery is tool-specific (Claude:
	// ANTHROPIC_MODEL env; codex: -m flag); when unset the tool uses its own default.
	if twm, ok := t.(tool.ToolWithModel); ok {
		if model != "" {
			twm.SetModel(model)
		}
	}

	// [tool] binary replaces the executable coi launches for the tool (e.g. a
	// wrapper script). Like the codex flags above, it travels inside a shell
	// command string, so reject an unsafe value loudly instead of letting the
	// setter drop it silently.
	if cfg.Tool.Binary != "" {
		if err := tool.ValidateBinary(cfg.Tool.Binary); err != nil {
			return nil, err
		}
		if twb, ok := t.(tool.ToolWithBinary); ok {
			twb.SetBinary(cfg.Tool.Binary)
		}
	}

	if msg := config.UnknownPermissionModeWarning(cfg.Tool.PermissionMode); msg != "" {
		permissionModeWarning.Do(func() { fmt.Fprintln(os.Stderr, msg) })
	}

	// Set permission mode if the tool supports it
	if twpm, ok := t.(tool.ToolWithPermissionMode); ok {
		if cfg.Tool.PermissionMode != "" {
			twpm.SetPermissionMode(string(cfg.Tool.PermissionMode))
		}
	}

	return t, nil
}

// resolveGitIdentity picks the commit identity to install in the container, in
// precedence order:
//
//  1. an explicit [git] name/email from trusted-scope config (the sanitizer
//     strips these from untrusted project config), so a user can pin a container
//     identity distinct from their host git config;
//  2. otherwise, when seed_host_identity is enabled (the default), the user's
//     trusted global git config (user.name/user.email);
//  3. otherwise nothing — SetupGitIdentityGuard's user.useConfigOnly=true stays
//     the fail-closed boundary and the tool must set an identity itself.
//
// It never reads project-local git config, so an untrusted checkout cannot
// choose the author identity that will be installed in the container.
func resolveGitIdentity(gitCfg *config.GitConfig) session.GitIdentity {
	if gitCfg != nil {
		explicit := session.GitIdentity{Name: gitCfg.Name, Email: gitCfg.Email}
		if explicit.Complete() {
			return explicit
		}
	}
	if !gitCfg.IsSeedHostIdentityEnabled() {
		return session.GitIdentity{}
	}
	// Inside a macOS VM, `git config --global` reads the VM's gitconfig, not the
	// Mac user's. Read the Mac home's config first, the way git itself would for
	// that user (HOME pointed at it, so ~ in include.path/includeIf resolves to
	// the Mac home, not the guest's), then fall back to the guest's global
	// config. Each source must yield a complete identity on its own so name and
	// email never come from different hosts.
	if home := macHostHome(); home != "" {
		if id := gitIdentityFrom(macHomeEnv(home), "--includes"); id.Complete() {
			return id
		}
	}
	if id := gitIdentityFrom(nil); id.Complete() {
		return id
	}
	return session.GitIdentity{}
}

// macHostHome is a seam for tests.
var macHostHome = vmhost.MacHostHome

// macHomeEnv returns an environment under which `git config --global` resolves
// against the Mac home: HOME and XDG_CONFIG_HOME point there, and any
// GIT_CONFIG_GLOBAL override (which would otherwise win over HOME and belongs to
// the guest) is dropped.
func macHomeEnv(home string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "XDG_CONFIG_HOME=") || strings.HasPrefix(kv, "GIT_CONFIG_GLOBAL=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"))
}

// gitIdentityFrom reads user.name/user.email via `git config --global` under env
// (nil inherits the process environment), with any extra flags.
func gitIdentityFrom(env []string, extra ...string) session.GitIdentity {
	get := func(key string) string {
		args := append([]string{"config", "--global"}, extra...)
		args = append(args, "--get", key)
		cmd := exec.Command("git", args...)
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	return session.GitIdentity{Name: get("user.name"), Email: get("user.email")}
}

// buildCLICommand builds the CLI command string to execute in the container.
// It handles --no-tool (bash instead of the tool), session ID discovery, tool
// command building, and dummy mode override. workspacePath is the workspace
// path inside the container, where the tool stored its conversations.
func buildCLICommand(sessionID string, useResumeFlag, restoreOnly bool, sessionsDir, resumeID, workspacePath string, t tool.Tool) string {
	if noTool {
		return "bash"
	}

	// Determine resume mode and CLI session ID
	var cliSessionID string
	if useResumeFlag || restoreOnly {
		// Try to discover the tool's internal session ID from saved state
		// The exact discovery mechanism is tool-specific (e.g. some tools read
		// config files, others the project directory of workspacePath) and
		// may return "" if no previous session can be found (start fresh).
		var sessionStatePath string
		if configDir := t.ConfigDirName(); configDir != "" {
			sessionStatePath = filepath.Join(sessionsDir, resumeID, configDir)
		} else {
			sessionStatePath = filepath.Join(sessionsDir, resumeID)
		}
		cliSessionID = t.DiscoverSessionID(sessionStatePath, workspacePath)
	}

	// Build command using tool abstraction
	// This handles tool-specific flags (--verbose, --permission-mode, etc.)
	cmd := t.BuildCommand(sessionID, useResumeFlag || restoreOnly, cliSessionID)

	// Handle dummy mode override (for testing)
	if os.Getenv("COI_USE_DUMMY") == "1" {
		if len(cmd) > 0 {
			cmd[0] = "dummy"
		}
		fmt.Fprintf(os.Stderr, "Using dummy (test stub) for faster testing\n")
	}

	return strings.Join(cmd, " ")
}

// toolMissingExitCode is the status a launch exits with when the tool binary
// is not in the container: bash's own "command not found" status.
const toolMissingExitCode = 127

// guardToolInstalled wraps cmd so that, when its binary (the first word) is
// not in the container, the launch prints coi's hint instead of bash's
// "command not found", with the same status. The check runs in the launch
// shell after the pre-launch steps, so a tool they install still passes.
// command -v also checks an absolute [tool] binary for the exec bit.
// The result goes inside the tmux wrapper's single quotes: no quotes or $.
func guardToolInstalled(toolName, cmd string) string {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return cmd
	}
	binary := fields[0]
	return fmt.Sprintf(
		"if command -v %[1]s >/dev/null 2>&1; then %[2]s; else echo coi: %[1]s not found in this container. "+
			"%[3]s >&2; (exit %[4]d); fi",
		binary, cmd, toolInstallHint(toolName), toolMissingExitCode,
	)
}

// toolInstallHint is the remedy guardToolInstalled prints. Brackets are
// escaped: the hint runs through bash, where an unquoted [x] is a glob.
func toolInstallHint(toolName string) string {
	if !tool.IsBuiltin(toolName) {
		return fmt.Sprintf("%s is a declared tool, and coi build does not install it: %s.", toolName, escapedDeclaredToolRemedy)
	}
	return fmt.Sprintf("If %s is missing from the image, add it to \\[container.build\\] agents, "+
		"run coi build --force, then recreate a persistent container.", toolName)
}

// declaredToolRemedy is how a declared tool gets into the container: coi
// build installs only built-in tools, so its binary must come from the
// user's own build or pre-launch steps.
const declaredToolRemedy = "install its binary with [container.build] script or commands or [tool] pre_launch"

// escapedDeclaredToolRemedy is declaredToolRemedy for toolInstallHint,
// escaped once rather than on every launch.
var escapedDeclaredToolRemedy = strings.NewReplacer("[", `\[`, "]", `\]`).Replace(declaredToolRemedy)

// buildContainerEnv constructs the environment variables map and user pointer for container execution.
// It sets HOME, TERM (sanitized), IS_SANDBOX, merges config environment, resolves forward_env, and
// runs env_commands (host commands whose trimmed stdout is injected). A failing env_command is fatal.
// It also returns the source of each config-set variable, for the grants report.
func (a *App) buildContainerEnv(result *session.SetupResult) (map[string]string, *int, session.EnvGrants, error) {
	user := container.CodeUID
	if result.RunAsRoot {
		user = 0
	}
	userPtr := &user

	containerEnv := map[string]string{
		"HOME":       result.HomeDir,
		"TERM":       terminal.SanitizeTerm(os.Getenv("TERM")),
		"IS_SANDBOX": "1",
	}

	// Set env vars for every forwarded socket (SSH_AUTH_SOCK for the SSH agent,
	// plus any configured [[sockets]] entries with an `env` name).
	for env, path := range result.SocketEnv {
		containerEnv[env] = path
	}

	// Published [[ports]]: tell the session which host port each service
	// landed on (COI_PORT_<NAME> -> host port, #558).
	for env, port := range result.PortsEnv {
		containerEnv[env] = port
	}

	// Set TZ if timezone was configured
	if result.Timezone != "" {
		containerEnv["TZ"] = result.Timezone
	}

	// Apply the config-sourced env layers (defaults.environment -> forward_env ->
	// env_commands, last-wins), shared with coi run's runEnv.
	envSources, err := a.applyConfigEnv(containerEnv)
	if err != nil {
		return nil, nil, session.EnvGrants{}, err
	}

	// Sanitize TERM if user explicitly provided it via config
	if userTerm, exists := containerEnv["TERM"]; exists {
		containerEnv["TERM"] = terminal.SanitizeTerm(userTerm)
	}

	return containerEnv, userPtr, envSources, nil
}

// resolveForwardedEnvVarNames returns the subset of env var names that are actually
// set on the host. This is used to inform the context file about what's available.
func resolveForwardedEnvVarNames(names []string) []string {
	var resolved []string
	for _, name := range names {
		if _, ok := os.LookupEnv(name); ok {
			resolved = append(resolved, name)
		}
	}
	return resolved
}

// mergeToolEnv adds tool-specific environment variables (if the tool implements ToolWithContainerEnv).
func mergeToolEnv(env map[string]string, t tool.Tool, workspacePath string) {
	for k, v := range session.ToolContainerEnv(t, workspacePath) {
		env[k] = v
	}
}

// sessionDiscoveryTimeoutSec bounds the in-container session lookup, so a
// stuck tool never blocks the launch.
const sessionDiscoveryTimeoutSec = 30

// discoverContainerSession runs a ToolWithContainerSessionDiscovery tool's
// session lookup in the container before a resume, so DiscoverSessionID (and
// so buildCLICommand) sees the session. Best-effort: on any failure the tool
// resumes with its own fallback. Skipped in dummy mode (the stub has no DB).
func discoverContainerSession(mgr container.ContainerManager, t tool.Tool, resume bool, workspacePath string, opts container.ExecCommandOptions) {
	d, ok := t.(tool.ToolWithContainerSessionDiscovery)
	if !ok || !resume || os.Getenv("COI_USE_DUMMY") == "1" {
		return
	}
	lookup := d.SessionDiscoveryCommand(workspacePath)
	if len(lookup) == 0 {
		return
	}
	argv := append([]string{"timeout", strconv.Itoa(sessionDiscoveryTimeoutSec)}, lookup...)
	out, err := mgr.ExecArgsCapture(argv, opts)
	if err != nil {
		return
	}
	d.SetSessionDiscoveryOutput(out)
}

// runPreLaunch executes any pre-launch commands for the tool inside the container.
// Commands are run via ExecArgs (no shell interpretation) to prevent injection.
// Returns an error if any pre-launch command fails.
func runPreLaunch(mgr container.ContainerManager, t tool.Tool, opts container.ExecCommandOptions) error {
	pl, ok := t.(tool.ToolWithPreLaunch)
	if !ok {
		return nil
	}
	for _, argv := range pl.PreLaunch() {
		if len(argv) == 0 {
			continue
		}
		if err := mgr.ExecArgs(argv, opts); err != nil {
			return fmt.Errorf("pre-launch command %v failed: %w", argv, err)
		}
	}
	return nil
}

// userPreLaunchScriptPath is where coi writes the user's [tool] pre_launch
// commands inside the container. Root-owned and read-only to the agent, and
// rewritten on every launch so config changes apply. The tool command line
// only references this path, so the commands never have to survive the
// nested `tmux "bash -c '...'"` quoting.
const userPreLaunchScriptPath = "/etc/coi/pre-launch.sh"

// userPreLaunchTimeoutSec bounds each pre_launch command so a hung download
// can't keep the agent from starting.
const userPreLaunchTimeoutSec = 300

// userPreLaunchKillGraceSec is how long a timed-out command gets after TERM
// before timeout escalates to KILL (a command may ignore TERM).
const userPreLaunchKillGraceSec = 10

// renderUserPreLaunchScript builds the script that runs the user's [tool]
// pre_launch commands in order. Each is announced, bounded by a timeout, and
// never blocks the tool: a failure or timeout is reported and the script
// moves on. (These are the USER's commands; tool.ToolWithPreLaunch is the
// tool's own setup, run separately via runPreLaunch.)
//
// timeout runs with --foreground so the command stays in the terminal's
// foreground process group: Ctrl+C reaches it (skipping the remaining
// commands) and it may set terminal modes or open the terminal without being
// stopped. -k escalates to KILL after the grace period, so a command that
// ignores TERM still can't keep the agent from starting. Trade-off: with
// --foreground, timeout only signals the command itself, so a process it
// started in the background can outlive a timeout. stdin is /dev/null, so a
// command never sits waiting for input. The INT trap ends the script on
// Ctrl+C: uutils timeout (Ubuntu 26.04) exits 124 instead of dying of SIGINT,
// so bash alone would run the next command.
func renderUserPreLaunchScript(cmds []string, timeoutSec, killGraceSec int) string {
	var b strings.Builder
	fmt.Fprintf(&b, `#!/bin/bash
# Managed by coi: [tool] pre_launch commands, run before the tool starts.
# Each command gets %[1]ds; a failing or slow command never blocks the tool.
# Ctrl+C skips the remaining commands.
trap 'exit 130' INT
coi_pre_launch() {
	printf '[coi] pre-launch: %%s\n' "$1"
	timeout --foreground -k %[2]d %[1]d bash -c "$1" </dev/null
	local rc=$?
	if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
		printf '[coi] pre-launch command timed out after %[1]ds; starting the tool anyway\n'
	elif [ "$rc" -ne 0 ]; then
		printf '[coi] pre-launch command failed (exit %%s); starting the tool anyway\n' "$rc"
	fi
}
`, timeoutSec, killGraceSec)
	for _, c := range cmds {
		b.WriteString("coi_pre_launch " + container.ShellQuote(c) + "\n")
	}
	return b.String()
}

// withUserPreLaunch installs the [tool] pre_launch script in the container and
// returns cliCmd prefixed to run it first. With no commands configured it
// returns cliCmd unchanged. If the script can't be written the tool still
// starts — the pre-launch step is skipped with a warning, never a hard error.
func withUserPreLaunch(mgr container.ContainerManager, cmds []string, cliCmd string) string {
	if len(cmds) == 0 {
		return cliCmd
	}
	if _, err := mgr.ExecCommand("mkdir -p /etc/coi", container.ExecCommandOptions{Capture: true}); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: skipping [tool] pre_launch: %v\n", err)
		return cliCmd
	}
	if err := mgr.CreateFileWithOwner(userPreLaunchScriptPath, renderUserPreLaunchScript(cmds, userPreLaunchTimeoutSec, userPreLaunchKillGraceSec), 0, 0, "0755"); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: skipping [tool] pre_launch: %v\n", err)
		return cliCmd
	}
	// `trap : INT` keeps Ctrl+C during the pre-launch step from killing the
	// launching shell (which would end the session before the tool starts):
	// the tmux wrapper already traps INT, the direct (no-tmux) bash -c does not.
	return "trap : INT; bash " + userPreLaunchScriptPath + "; " + cliCmd
}

// directLaunch is a prepared direct (no tmux) launch: prepareDirect has run
// the pre-launch steps; runDirect runs the tool attached to the terminal.
type directLaunch struct {
	cmd  string
	opts container.ExecCommandOptions
}

// prepareDirect readies a direct launch with the env and user from
// buildContainerEnv: it merges the tool's env and runs the pre-launch steps,
// so a failure stops the launch before the grants report claims a start.
func (a *App) prepareDirect(result *session.SetupResult, containerEnv map[string]string, userPtr *int, sessionID string, useResumeFlag, restoreOnly bool, sessionsDir, resumeID string, t tool.Tool) (*directLaunch, error) {
	workspacePath := session.ContainerWorkspace(result)
	mergeToolEnv(containerEnv, t, workspacePath)

	discoverContainerSession(result.Manager, t, useResumeFlag || restoreOnly, workspacePath, container.ExecCommandOptions{
		User: userPtr,
		Cwd:  workspacePath,
		Env:  containerEnv,
	})
	cmdToRun := guardToolInstalled(t.Name(), buildCLICommand(sessionID, useResumeFlag, restoreOnly, sessionsDir, resumeID, workspacePath, t))

	// Run pre-launch commands (e.g., symlink creation) before the tool starts
	if err := runPreLaunch(result.Manager, t, container.ExecCommandOptions{
		User:    userPtr,
		Cwd:     workspacePath,
		Env:     containerEnv,
		Capture: true,
	}); err != nil {
		return nil, err
	}

	return &directLaunch{
		cmd: withUserPreLaunch(result.Manager, a.cfg.Tool.PreLaunch, cmdToRun),
		opts: container.ExecCommandOptions{
			User:        userPtr,
			Cwd:         workspacePath,
			Env:         containerEnv,
			Interactive: true, // Attach stdin/stdout/stderr for interactive session
		},
	}, nil
}

// runDirect runs the prepared tool in the container interactively.
func runDirect(result *session.SetupResult, d *directLaunch) error {
	_, err := result.Manager.ExecCommand(d.cmd, d.opts)
	return err
}

// sortedEnvKeys returns env's keys in lexicographic order so that command
// strings built from env are deterministic (and unit-testable).
func sortedEnvKeys(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// tmuxQuote quotes s as one word of a tmux command file. Only letters,
// digits and " +,-./:=@_" stay as they are; every other byte is an octal
// escape, so no quote, "$", "~", "#", control byte or non-UTF-8 byte is
// interpreted by tmux's parser.
func tmuxQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(" +,-./:=@_", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "\\%03o", c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// buildTmuxNewSessionCmd builds the tmux command (for a command file run with
// source-file) that creates a detached tmux session. Forwarded variables are
// passed via `-e KEY=VALUE` flags rather than as `export` statements, so they
// are not part of the pane's shell command.
func buildTmuxNewSessionCmd(sessionName, workspacePath, cliCmd string, env map[string]string) string {
	var envFlags strings.Builder
	for _, k := range sortedEnvKeys(env) {
		envFlags.WriteString(" -e ")
		envFlags.WriteString(tmuxQuote(k + "=" + env[k]))
	}
	return fmt.Sprintf(
		"new-session -d -s %s%s -c %s %s",
		tmuxQuote(sessionName),
		envFlags.String(),
		tmuxQuote(workspacePath),
		tmuxQuote("bash -c 'trap : INT; "+cliCmd+"; exec bash'"),
	)
}

// buildTmuxSetEnvironmentCmds returns one `set-environment` tmux command (for
// a command file run with source-file) per entry in env, scoped to the given
// session so values don't leak across other tmux sessions sharing the same
// server. Running these after `new-session` makes the variables available to
// any window or pane created later (which would otherwise inherit the tmux
// server's near-empty environment).
func buildTmuxSetEnvironmentCmds(sessionName string, env map[string]string) []string {
	cmds := make([]string, 0, len(env))
	for _, k := range sortedEnvKeys(env) {
		cmds = append(cmds, fmt.Sprintf(
			"set-environment -t %s %s %s",
			tmuxQuote(sessionName),
			tmuxQuote(k),
			tmuxQuote(env[k]),
		))
	}
	return cmds
}

// tmuxLaunch is a prepared tmux session: prepareTmux has run the pre-launch
// steps and made sure the session exists (creating it starts the tool);
// enterTmux attaches to it, or leaves it in the background.
type tmuxLaunch struct {
	session, workspacePath, cliCmd string
	userPtr                        *int
	env                            map[string]string
	// existing is set when the session was already there, so the tool in it
	// keeps running with the env it started with.
	existing bool
	// attachEnvFile is the container file the prep exec wrote env to for the
	// attach of a new session ("" if it wrote none).
	attachEnvFile string
}

// prepareTmux readies the tool's tmux session for background/monitoring
// support: it first refuses a container env name a shell cannot export, then
// runs the pre-launch steps, then reuses the session if it exists, else
// creates it, which starts the tool. The caller reports the grants next,
// knowing whether this launch started the tool or reaches one already running;
// nothing is visible until enterTmux attaches. With attach, a new session's
// prep also writes the env file for the attach.
func (a *App) prepareTmux(result *session.SetupResult, containerEnv map[string]string, userPtr *int, sessionID string, useResumeFlag, restoreOnly, attach bool, sessionsDir, resumeID string, t tool.Tool) (*tmuxLaunch, error) {
	l := &tmuxLaunch{
		session:       session.TmuxSessionName(result.ContainerName),
		workspacePath: session.ContainerWorkspace(result),
		userPtr:       userPtr,
		env:           containerEnv,
	}

	mergeToolEnv(containerEnv, t, l.workspacePath)
	// Before the session lookup and the pre-launch execs: that lookup swallows
	// its error and runPreLaunch wraps one as "pre-launch command ... failed",
	// so a bad name checked later is hidden or misreported. Only the attach
	// sources the script: a background session gets its env from tmux.
	attachEnv, err := container.EnvScript(containerEnv)
	if err != nil {
		return nil, err
	}
	if !attach {
		attachEnv = ""
	}
	discoverContainerSession(result.Manager, t, useResumeFlag || restoreOnly, l.workspacePath, container.ExecCommandOptions{
		User: userPtr,
		Cwd:  l.workspacePath,
		Env:  containerEnv,
	})
	cliCmd := guardToolInstalled(t.Name(), buildCLICommand(sessionID, useResumeFlag, restoreOnly, sessionsDir, resumeID, l.workspacePath, t))

	// Run pre-launch commands (e.g., symlink creation) before the tool starts
	if err := runPreLaunch(result.Manager, t, container.ExecCommandOptions{
		User:    userPtr,
		Cwd:     l.workspacePath,
		Env:     containerEnv,
		Capture: true,
	}); err != nil {
		return nil, err
	}

	// The user's [tool] pre_launch commands run in the pane, before the tool,
	// for both a new tmux session and a command sent into an existing one.
	l.cliCmd = withUserPreLaunch(result.Manager, a.cfg.Tool.PreLaunch, cliCmd)

	// One exec prepares the session: reuse it if it exists, else create it
	// (detached, so the tmux server owns it and a detach only ends the attach
	// process), then (re)apply the forwarded env so panes opened later inherit
	// it — even on a session created by an older binary that didn't populate
	// the update-environment. `new-session -d` starts the server itself and
	// returns once the session exists, so no server warm-up or readiness poll
	// is needed. This replaces ~6 sequential incus round trips.
	// When the tool exits the pane falls back to bash so the user can still
	// interact: exit (leaves container running), Ctrl+b d (detach), or
	// sudo shutdown 0 (stop). trap : INT keeps bash alive on Ctrl+C while
	// Ctrl+C still works in the tool; exec bash avoids nested shells.
	createCmd := buildTmuxNewSessionCmd(l.session, l.workspacePath, l.cliCmd, containerEnv)
	prepOut, prepErr := result.Manager.ExecCommand(
		buildTmuxPrepScript(l.session, buildTmuxOptionCmds(a.cfg.Shell)),
		container.ExecCommandOptions{
			Capture: true,
			User:    userPtr,
			Cwd:     l.workspacePath,
			Stdin:   strings.NewReader(buildTmuxPrepInput(createCmd, buildTmuxSetEnvironmentCmds(l.session, containerEnv), attachEnv)),
		},
	)
	l.existing = strings.Contains(prepOut, tmuxPrepExisting)
	l.attachEnvFile = tmuxPrepAttachEnvFile(prepOut)
	if !l.existing && !strings.Contains(prepOut, tmuxPrepCreated) {
		return nil, fmt.Errorf("failed to create tmux session: %w", prepErr)
	}
	if strings.Contains(prepOut, tmuxPrepEnvFailed) {
		fmt.Fprintf(os.Stderr, "warning: failed to set some tmux session env vars on %s\n", l.session)
	}
	return l, nil
}

// enterTmux attaches to the prepared session, or (detached) leaves it running
// in the background, sending the tool command into it if it already existed.
func (a *App) enterTmux(result *session.SetupResult, l *tmuxLaunch, detached bool) error {
	target := container.ShellQuote(session.TmuxSessionTarget(result.ContainerName))
	switch {
	case l.existing && detached:
		// Send command to existing session
		if _, err := result.Manager.ExecArgsCapture(tmuxSendKeysArgs(result.ContainerName, l.cliCmd), container.ExecCommandOptions{
			Capture: true,
			User:    l.userPtr,
		}); err != nil {
			return fmt.Errorf("failed to send command to existing tmux session: %w", err)
		}
		fmt.Fprintf(os.Stderr, "Sent command to existing tmux session: %s\n", l.session)
		fmt.Fprintf(os.Stderr, "Use 'coi tmux capture %s' to view output\n", result.ContainerName)
		return nil
	case l.existing:
		fmt.Fprintf(os.Stderr, "Attaching to existing tmux session: %s\n", l.session)
		_, err := result.Manager.ExecCommand("tmux attach -t "+target, container.ExecCommandOptions{
			User:        l.userPtr,
			Cwd:         l.workspacePath,
			Interactive: true,
		})
		return err
	case detached:
		fmt.Fprintf(os.Stderr, "Created background tmux session: %s\n", l.session)
		fmt.Fprintf(os.Stderr, "Use 'coi tmux capture %s' to view output\n", result.ContainerName)
		fmt.Fprintf(os.Stderr, "Use 'coi tmux send %s \"<command>\"' to send commands\n", result.ContainerName)
		return nil
	case l.attachEnvFile != "":
		return result.Manager.ExecArgs(
			append(container.EnvFileArgs(l.attachEnvFile), "bash", "-c", "tmux attach -t "+target),
			container.ExecCommandOptions{
				User:        l.userPtr,
				Cwd:         l.workspacePath,
				Interactive: true,
			})
	default:
		_, err := result.Manager.ExecCommand("tmux attach -t "+target, container.ExecCommandOptions{
			User:        l.userPtr,
			Cwd:         l.workspacePath,
			Interactive: true,
			Env:         l.env,
		})
		return err
	}
}

// Markers buildTmuxPrepScript prints to report what it did.
const (
	tmuxPrepExisting  = "coi:tmux-existing"
	tmuxPrepCreated   = "coi:tmux-created"
	tmuxPrepEnvFailed = "coi:tmux-env-failed"
	// tmuxPrepAttachEnv starts the line that names the attach env file.
	tmuxPrepAttachEnv = "coi:tmux-attach-env "
)

// tmuxPrepAttachEnvFile returns the attach env file the prep script named in
// out, or "".
func tmuxPrepAttachEnvFile(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if p, ok := strings.CutPrefix(line, tmuxPrepAttachEnv); ok {
			return strings.TrimSpace(p)
		}
	}
	return ""
}

// tmuxRightClickMenuKeys are the root-table bindings that open tmux's
// right-click pane menu: a plain right-click, and Alt+right-click, which
// opens it even over a program that tracks the mouse.
var tmuxRightClickMenuKeys = []string{"MouseDown3Pane", "M-MouseDown3Pane"}

// buildTmuxOptionCmds returns the tmux commands that apply the [shell.tmux]
// options to the container's tmux server. Key bindings are server-wide, and
// the server in a coi container only runs coi's sessions. With the menu
// disabled, the right-click bindings are removed: tmux then passes a
// right-click to a pane whose program tracks the mouse, and otherwise ignores
// it. Turning the menu on (right_click_menu = true) adds nothing: the image's
// default bindings apply, and in a persistent container where coi already
// removed them they come back when the tmux server restarts, since coi does
// not rebind keys the user may have changed.
func buildTmuxOptionCmds(cfg config.ShellConfig) []string {
	if cfg.TmuxRightClickMenuEnabled() {
		return nil
	}
	cmds := make([]string, 0, len(tmuxRightClickMenuKeys))
	for _, k := range tmuxRightClickMenuKeys {
		cmds = append(cmds, "tmux unbind-key -q -n "+k)
	}
	return cmds
}

// buildTmuxPrepInput returns the prep script's stdin: createCmd on the first
// line, the number of env commands, the env commands (one line each:
// tmuxQuote escapes newlines), then attachEnv, the env script for the
// attach (EnvScript; "" when nothing attaches).
func buildTmuxPrepInput(createCmd string, envCmds []string, attachEnv string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%d\n", createCmd, len(envCmds))
	for _, c := range envCmds {
		b.WriteString(c)
		b.WriteByte('\n')
	}
	b.WriteString(attachEnv)
	return b.String()
}

// buildTmuxPrepScript returns one shell script that reuses the named tmux
// session or creates it, then sets its env and runs the option commands. The
// create and env commands (buildTmuxPrepInput) come on stdin and run from
// 0600 files with source-file: they carry the env values, which must not
// appear in any process's command line. It prints tmuxPrepExisting or
// tmuxPrepCreated (nothing if the create failed) and tmuxPrepEnvFailed if the
// env commands failed. When it creates the session and stdin ends with an
// attach env script, it keeps that in a 0600 file and names it after
// tmuxPrepAttachEnv; otherwise it deletes the file. A failed option command
// does not fail the launch.
func buildTmuxPrepScript(sessionName string, optionCmds []string) string {
	var b strings.Builder
	b.WriteString("c=$(mktemp) && e=$(mktemp) && a=$(mktemp) || exit 1\n")
	b.WriteString("trap 'rm -f \"$c\" \"$e\" ${a:+\"$a\"}' EXIT\n")
	b.WriteString("{ IFS= read -r l && printf '%s\\n' \"$l\" >\"$c\" && IFS= read -r k && i=0 && " +
		"while [ \"$i\" -lt \"$k\" ]; do IFS= read -r l && printf '%s\\n' \"$l\" && i=$((i+1)) || exit 1; done >\"$e\" && " +
		"cat >\"$a\"; } || exit 1\n")
	// "=" makes the target an exact name: a bare name also matches any
	// session it prefixes (e.g. a user's "coi-<container>-dev").
	fmt.Fprintf(&b, "if tmux has-session -t %s 2>/dev/null; then echo %s; else tmux start-server \\; source-file \"$c\" || exit 1; echo %s; "+
		"if [ -s \"$a\" ]; then echo \"%s$a\"; a=; fi; fi\n",
		container.ShellQuote("="+sessionName), tmuxPrepExisting, tmuxPrepCreated, tmuxPrepAttachEnv)
	fmt.Fprintf(&b, "tmux source-file \"$e\" || echo %s\n", tmuxPrepEnvFailed)
	for _, c := range optionCmds {
		fmt.Fprintf(&b, "%s || true\n", c)
	}
	return b.String()
}

// resolveTimezone determines the timezone to apply to the container.
// Returns an IANA timezone name (e.g., "America/New_York") or "" for UTC/undetected.
func resolveTimezone(cfg *config.Config) string {
	// Use config
	switch strings.ToLower(cfg.Timezone.Mode) {
	case "host", "":
		return detectHostTimezone()
	case "fixed":
		if container.ValidateTimezone(cfg.Timezone.Name) {
			return cfg.Timezone.Name
		}
		fmt.Fprintf(os.Stderr, "Warning: invalid timezone.name %q in config, falling back to UTC\n", cfg.Timezone.Name)
		return ""
	case "utc":
		return ""
	default:
		fmt.Fprintf(os.Stderr, "Warning: unknown timezone.mode %q, falling back to host detection\n", cfg.Timezone.Mode)
		return detectHostTimezone()
	}
}

// detectHostTimezone wraps container.DetectHostTimezone with warning output
func detectHostTimezone() string {
	tz, err := container.DetectHostTimezone()
	if err != nil || tz == "" {
		fmt.Fprintf(os.Stderr, "Warning: could not detect host timezone, container will use UTC\n")
		return ""
	}
	return tz
}

// monitorGateway returns the container's gateway lookup for the monitor, asked
// only once it sees a socket to a DNS or DHCP port. Not cached here: the
// network package keeps successes only, so a failed lookup is retried at the
// next ask.
func monitorGateway(containerName string) func() string {
	return func() string {
		gw, _ := network.GetContainerGatewayIP(containerName)
		return gw
	}
}

// startMonitorDaemon launches the security monitor daemon. It is a package
// variable so tests can capture the DaemonConfig each caller builds — the
// start-up-window decisions of the run, shell and supervisor paths — without
// starting a real monitor, which polls a container through Incus.
var startMonitorDaemon = func(ctx context.Context, cfg monitor.DaemonConfig) (monitor.MonitorDaemon, error) {
	return monitor.StartDaemon(ctx, cfg)
}

// startMonitoringDaemon starts the background security monitor
func startMonitoringDaemon(ctx context.Context, containerName, workspacePath string, ioStartupWindow bool, cfg *config.Config, allowedCIDRs []string, permitted monitor.PermittedDestinationFunc, permitsReady <-chan struct{}, portPermitted func(proto, ip string, port int) bool, log *logger.SessionLogger, daemon *monitor.MonitorDaemon) error {
	// Get home directory for audit log
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("failed to get home directory: %w", err)
	}

	auditLogPath := filepath.Join(homeDir, ".coi", "audit", containerName+".jsonl")

	daemonCfg := monitorDaemonConfig(cfg, containerName, workspacePath, auditLogPath, allowedCIDRs, permitted, permitsReady, portPermitted)
	daemonCfg.IOStartupWindow = ioStartupWindow
	daemonCfg.AllowedCIDRsProvider = allowlistCIDRsProvider(cfg, containerName, network.GetContainerIP)
	daemonCfg.OnThreat = func(threat monitor.ThreatEvent) {
		log.Printf("[monitor] threat detected: %s severity=%s", threat.Title, threat.Level)
	}
	daemonCfg.OnError = func(err error) {
		// Generic label: this callback now carries both collection errors and
		// the responder's kill-path cleanup warnings (which are self-describing).
		log.Errorf("[monitor] error: %v", err)
	}
	daemonCfg.OnAuditLockWait = printAuditLockWait
	daemonCfg.OnAction = func(action, message string) {
		// Record the security action durably in the session log, and surface
		// it on the terminal. OnAction fires ONLY on auto-pause/kill — both of
		// which freeze or end the session — so unlike the recurring background
		// diagnostics that motivated issue #372 this one-shot banner does not
		// corrupt a live TUI, and for the pause path it carries the only
		// on-screen "coi unfreeze" recovery hint (the session would otherwise
		// just appear to hang).
		log.Errorf("[security] %s", message)
		fmt.Fprintf(os.Stderr, "\n\n*** SECURITY: %s ***\n\n", message)
	}

	// Start daemon
	d, err := startMonitorDaemon(ctx, daemonCfg)
	if err != nil {
		return err
	}

	*daemon = d
	fmt.Fprintf(os.Stderr, "[security] Process/filesystem monitoring started (audit log: %s)\n", auditfile.DayPattern(auditLogPath))
	return nil
}

// printAuditLockWait says a monitor's start is waiting for its audit log's
// lock. It fires in the start-monitoring phase, before the session attaches,
// like the "monitoring started" lines, so stderr is safe.
func printAuditLockWait(path string) {
	fmt.Fprintf(os.Stderr, "[security] Waiting for audit log %s: another coi process holds it (coi clean pruning it, or another monitor)...\n", path)
}

// monitorDaemonConfig builds the security monitor's config from cfg, without
// its callbacks and allowlist provider.
func monitorDaemonConfig(cfg *config.Config, containerName, workspacePath, auditLogPath string, allowedCIDRs []string, permitted monitor.PermittedDestinationFunc, permitsReady <-chan struct{}, portPermitted func(proto, ip string, port int) bool) monitor.DaemonConfig {
	return monitor.DaemonConfig{
		ContainerName:              containerName,
		WorkspacePath:              workspacePath,
		CodeUser:                   container.CodeUser,
		PollInterval:               time.Duration(cfg.Monitoring.PollIntervalSec) * time.Second,
		AuditLogPath:               auditLogPath,
		AuditLogRetentionDays:      config.IntVal(cfg.Monitoring.AuditLogRetentionDays),
		AllowedCIDRs:               allowedCIDRs,
		NetworkMode:                cfg.Network.Mode,
		PermittedDestination:       permitted,
		PermittedDestinationReady:  permitsReady,
		ExplicitPortPermit:         portPermitted,
		Gateway:                    monitorGateway(containerName),
		AllowedDomains:             cfg.Network.AllowedDomains,
		GTFOBinsDir:                cfg.Detection.GTFOBinsDir,
		SigmaDir:                   cfg.Detection.SigmaDir,
		FileReadThresholdMB:        cfg.Monitoring.FileReadThresholdMB,
		FileReadRateMBPerSec:       cfg.Monitoring.FileReadRateMBPerSec,
		ProcessCountThreshold:      cfg.Monitoring.ProcessCountThreshold,
		ProcessSpawnRateThreshold:  config.IntVal(cfg.Monitoring.ProcessSpawnRateThreshold),
		AutoPauseOnHigh:            config.BoolVal(cfg.Monitoring.AutoPauseOnHigh),
		AutoKillOnCritical:         config.BoolVal(cfg.Monitoring.AutoKillOnCritical),
		ForensicsOnKill:            cfg.Monitoring.IsForensicsOnKillEnabled(),
		ReverseShellOneLinerPolicy: config.StringVal(cfg.Monitoring.ReverseShellOneLiners),
		RejectedBurstThreshold:     cfg.Monitoring.RejectedBurstThreshold,
		RejectedBurstWindowSec:     cfg.Monitoring.RejectedBurstWindowSec,
	}
}

// startNFTMonitoringDaemon starts the nftables network monitor
func startNFTMonitoringDaemon(ctx context.Context, containerName string, cfg *config.Config, allowedCIDRs []string, permitted monitor.PermittedDestinationFunc, permitsReady <-chan struct{}, portPermitted func(proto, ip string, port int) bool, log *logger.SessionLogger, daemon *nftmonitor.NFTMonitorDaemon) error {
	// Route the nft monitor's COI_NFT_DEBUG diagnostics to the session log
	// instead of the user's attached terminal (issue #372 class).
	nftmonitor.SetLogger(log)

	// Get container IP. 30 retries (matching restricted-mode network setup's
	// DHCP wait): in open mode nothing upstream waits for the lease, and the
	// run pipeline reaches this phase seconds after launch — 3 retries (~2 s)
	// intermittently missed the IP under load, silently skipping nft
	// monitoring with only a stderr warning.
	containerIP, err := network.GetContainerIPWithRetries(containerName, 30)
	if err != nil {
		return fmt.Errorf("failed to get container IP: %w", err)
	}

	// Get gateway IP
	gatewayIP, err := network.GetContainerGatewayIP(containerName)
	if err != nil {
		// Non-fatal - we can still monitor without gateway IP check
		gatewayIP = ""
	}

	// Get home directory for audit log
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("failed to get home directory: %w", err)
	}

	auditLogPath := filepath.Join(homeDir, ".coi", "audit", containerName+"-nft.jsonl")

	// Create NFT daemon config
	nftCfg := nftMonitorConfig(cfg, containerName, containerIP, gatewayIP, auditLogPath, allowedCIDRs, permitted, permitsReady, portPermitted)
	nftCfg.OnThreat = func(threat nftmonitor.ThreatEvent) {
		log.Printf("[nft] threat detected: %s severity=%s", threat.Title, threat.Level)
	}
	nftCfg.OnAction = func(action, message string) {
		// Record the security action durably in the session log, and surface
		// it on the terminal. OnAction fires ONLY on auto-pause/kill — both of
		// which freeze or end the session — so unlike the recurring background
		// diagnostics that motivated issue #372 this one-shot banner does not
		// corrupt a live TUI, and for the pause path it carries the only
		// on-screen "coi unfreeze" recovery hint (the session would otherwise
		// just appear to hang).
		log.Errorf("[security] %s", message)
		fmt.Fprintf(os.Stderr, "\n\n*** SECURITY: %s ***\n\n", message)
	}
	nftCfg.OnError = func(err error) {
		log.Errorf("[nft] error: %v", err)
	}
	nftCfg.OnAuditLockWait = printAuditLockWait

	// Start daemon
	d, err := nftmonitor.StartDaemon(ctx, nftCfg)
	if err != nil {
		return err
	}

	*daemon = d
	fmt.Fprintf(os.Stderr, "[security] NFT network monitoring started (audit log: %s)\n", auditfile.DayPattern(auditLogPath))
	return nil
}

// nftMonitorConfig builds the nft monitor's config from cfg, without its
// callbacks. The nft monitor sees packet attempts, never a socket past its
// handshake, so the permit check it gets always answers established=false.
func nftMonitorConfig(cfg *config.Config, containerName, containerIP, gatewayIP, auditLogPath string, allowedCIDRs []string, permitted monitor.PermittedDestinationFunc, permitsReady <-chan struct{}, portPermitted func(proto, ip string, port int) bool) nftmonitor.Config {
	var nftPermitted func(proto, ip string, port int) bool
	if permitted != nil {
		nftPermitted = func(proto, ip string, port int) bool { return permitted(proto, ip, port, false) }
	}
	return nftmonitor.Config{
		ContainerName:             containerName,
		ContainerIP:               containerIP,
		AllowedCIDRs:              allowedCIDRs,
		NetworkMode:               cfg.Network.Mode,
		PermittedDestination:      nftPermitted,
		PermittedDestinationReady: permitsReady,
		ExplicitPortPermit:        portPermitted,
		GatewayIP:                 gatewayIP,
		AuditLogPath:              auditLogPath,
		AuditLogRetentionDays:     config.IntVal(cfg.Monitoring.AuditLogRetentionDays),
		RateLimitPerSecond:        cfg.Monitoring.NFT.RateLimitPerSecond,
		DNSQueryThreshold:         cfg.Monitoring.NFT.DNSQueryThreshold,
		RejectedBurstThreshold:    cfg.Monitoring.RejectedBurstThreshold,
		RejectedBurstWindowSec:    cfg.Monitoring.RejectedBurstWindowSec,
		LogDNSQueries:             config.BoolVal(cfg.Monitoring.NFT.LogDNSQueries),
		LimaHost:                  cfg.Monitoring.NFT.LimaHost,
		ForensicsOnKill:           cfg.Monitoring.IsForensicsOnKillEnabled(),
		AutoPauseOnHigh:           config.BoolVal(cfg.Monitoring.AutoPauseOnHigh),
		AutoKillOnCritical:        config.BoolVal(cfg.Monitoring.AutoKillOnCritical),
	}
}

// resolveDomainsToHostCIDRs builds the CIDR list the monitor uses to decide
// whether a connection is going somewhere the allowlist permits.
//
// It compiles allowed_domains through the same AllowPolicy the firewall uses, so
// the monitor's idea of "allowed" and the firewall's cannot drift apart. That
// drift was a real bug: entries were previously fed to the resolver raw, so a
// wildcard was resolved as its BASE domain and the monitor ended up holding
// addresses the container never dials. Every legitimate connection then looked
// like an "Unauthorized connection attempt" at ThreatLevelHigh — which, with
// auto_pause_on_high, pauses the container mid-task. Wildcards are now rejected
// outright, and going through the policy is what keeps it that way.
//
// The compiled policy and the per-name answers are returned too, for the
// explicit port permits (network.NewExplicitPortPermits).
func resolveDomainsToHostCIDRs(domains []string) (cidrs []string, policy *network.AllowPolicy, resolved map[string][]string) {
	if len(domains) == 0 {
		return nil, nil, nil
	}

	policy, err := network.NewAllowPolicy(domains)
	if err != nil {
		// Setup would have failed on this already; the monitor must not silently
		// carry on with a half-understood allowlist.
		network.Warnf("Warning: allowed_domains could not be compiled for monitoring: %v", err)
		return nil, nil, nil
	}

	// Literal IP/CIDR entries need no resolution at all.
	cidrs = append([]string(nil), policy.StaticCIDRs()...)

	if names := policy.Names(); len(names) > 0 {
		resolver := network.NewResolver(&network.IPCache{})
		resolved, err = resolver.ResolveAll(names)
		if err != nil {
			// Route through the network session logger, not os.Stderr — in a coi
			// shell os.Stderr is the user's tmux terminal (issue #372). The resolver
			// already logs each failed domain to the session log; this records the
			// monitoring-phase context alongside it.
			network.Warnf("Warning: some allowed domains failed to resolve for monitoring: %v", err)
		}
		for _, ips := range resolved {
			for _, ip := range ips {
				if strings.Contains(ip, "/") {
					cidrs = append(cidrs, ip)
				} else {
					cidrs = append(cidrs, ip+"/32")
				}
			}
		}
	}

	return cidrs, policy, resolved
}
