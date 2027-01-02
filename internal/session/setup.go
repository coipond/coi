// Package session sets up, runs and tears down coi sessions: container
// launch and configuration, mounts, credentials, git identity and guards,
// security hardening, and cleanup.
package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/limits"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/timing"
	"github.com/coipond/coi/internal/tool"
)

// Container images: DefaultImage is the stock base image, CoiImage the
// coi-built image used by default.
const (
	DefaultImage = "images:ubuntu/22.04"
	CoiImage     = "coi-default"
)

// GitOptions groups the git identity and commit-attribution settings applied
// inside the container. Grouping keeps the related [git] config together as
// SetupOptions is decomposed from a flat bag into a tree.
type GitOptions struct {
	Identity                 GitIdentity // Resolved host git identity to configure inside the container
	Readonly                 bool        // Identity is provided by a read-only ~/.gitconfig mount; skip the in-container git config writes
	StripAttribution         bool        // [git] strip_attribution: install the global commit-msg hook stripping AI co-author/footer lines
	StripAttributionPatterns []string    // [git] strip_attribution_patterns: override the default strip patterns (grep -E, per line)
	ProtectedBranches        []string    // [git] protected_branches (already resolved): pre-commit/pre-push guard set; empty = guard off
}

// SecurityOptions groups the container's security posture: which host paths are
// mounted read-only or masked, host-side immutability, and the docker /
// kernel-surface hardening flags (read together by hardeningPolicyFrom).
type SecurityOptions struct {
	ProtectedPaths            []string               // Paths to mount read-only (e.g., .git/hooks, .vscode)
	Config                    *config.SecurityConfig // Security config so worktree-config expansion honors disable_protection/writable_paths (nil = expand unconditionally)
	SecretPaths               []string               // Workspace-relative globs to MASK (empty read-only mount hides contents)
	HostImmutable             bool                   // Apply chattr +i on host-side protected paths (set by CLI from config)
	Docker                    bool                   // [container] docker: nesting + syscall interception + low-port sysctl (precedence vs ReduceKernelSurface resolved by container.HardeningPolicy.DockerEnabled)
	ReduceKernelSurface       bool                   // [security] reduce_kernel_surface: deny high-risk kernel-escape syscalls; wins over Docker
	ReduceKernelSurfaceStrict bool                   // [security] reduce_kernel_surface_strict: additionally deny perf_event_open (implies ReduceKernelSurface)
	NoSudo                    bool                   // [security] passwordless_sudo = false: no sudo for the code user this session
}

// NetworkOptions groups network isolation and host<->container forwarding.
type NetworkOptions struct {
	Config          *config.NetworkConfig // Network isolation mode + rules
	Ports           *PortConfig           // Configured [[ports]] entries to publish on the host
	Sockets         *SocketConfig         // Forwarded host unix sockets
	ForwardSSHAgent bool                  // Forward host SSH agent to container
	StartAgentRelay AgentRelayStarter     // Brings up the SSH agent relay (nil = agent not forwarded)
}

// ContextOptions groups the sandbox-context injection settings.
type ContextOptions struct {
	FilePath         string   // Custom context .md file on host (overrides tool default)
	ProfileFile      string   // Profile context .md file (appended to sandbox context)
	Auto             *bool    // Auto-inject sandbox context into tool's native system (default: true)
	JSON             *bool    // Write ~/SANDBOX_CONTEXT.json for programmatic consumers (default: true)
	JSONFilePath     string   // Custom context .json file on host (overrides the generated JSON)
	ForwardedEnvVars []string // Names of host env vars being forwarded (for context file)
}

// SetupOptions contains options for setting up a session. Cohesive groups of
// related settings live in sub-structs (Git, Security, Network, Context); the
// remaining fields are session/container basics that don't cluster.
type SetupOptions struct {
	WorkspacePath    string
	SessionName      string // [container] session_name: keys the session identity instead of the workspace path when set
	Image            string
	StoragePool      string   // [container] storage_pool: Incus storage pool for the container (empty = Incus default pool)
	Persistent       bool     // Keep container between sessions (don't delete on cleanup)
	DeleteProtection bool     // [container] delete_protection: protect the container from deletion (implies Persistent when persistent is unset)
	FreshToolMemory  bool     // [tool] memory = "fresh": drop the tool's memory files on a new session in a reused persistent container
	Skills           []string // [tool] skills: host skill folders copied into the tool's skills dir
	// SessionID identifies this launch (a new id, or the resumed one). The
	// session-mark phase records a new session's id in a container the launch
	// creates, so a later fresh resume can tell whose memory the container
	// holds; empty skips the mark.
	SessionID    string
	ResumeFromID string
	Slot         int
	// ProfileName and ProfileFromDefault are the profile this launch
	// resolved ("" when none). A displaced memory save records them for a
	// session that has no metadata of its own, so the resume command it
	// prints finds the session again: a profile can select the tool, and
	// with it the sessions directory the resume reads.
	ProfileName           string
	ProfileFromDefault    bool
	MountConfig           *MountConfig              // Multi-mount support
	UntrustedRefusals     []config.UntrustedRefusal // Settings refused from untrusted config, recorded in the audit log
	UnapprovedDomains     []UnapprovedDomains       // allowed_domains lists of untrusted sources not approved, recorded in the audit log
	CredentialConfig      *CredentialConfig         // Configured [[credentials]] entries (catalog + ad-hoc)
	SessionsDir           string                    // e.g., ~/.coi/sessions-claude
	CLIConfigPath         string                    // e.g., ~/.claude (host CLI config to copy credentials from)
	ConfigEnv             map[string]string         // container env values from [defaults.environment] and forward_env; the Bedrock check reads its sign-in variables from them and passes only the resolved AWS_PROFILE on, never prints them
	ConfigEnvNames        []string                  // env_commands names delivered to the container; values unknown until start, the Bedrock check reads names only
	Tool                  tool.Tool                 // AI coding tool being used
	PermissionMode        string                    // Tool permission mode: "bypass" (default) or "interactive"; gates Claude auto-mode suppression (#764)
	DisableShift          bool                      // Disable UID shifting (for Colima/Lima environments)
	LimitsConfig          *config.LimitsConfig      // Resource and time limits
	IncusProject          string                    // Incus project name
	PreserveWorkspacePath bool                      // Mount workspace at same path as host instead of /workspace
	Timezone              string                    // Resolved IANA timezone name (e.g., "America/New_York"), empty for UTC
	Alias                 string                    // Human-friendly alias for this container (set user.coi.alias)
	ReadyTimeout          int                       // Seconds to wait for the container to become ready (<=0 = default 30)
	ContainerName         string                    // Use existing container (for testing) - skips container creation
	Logger                func(string)
	// OnContainerUp, when set, is called once the session's container exists
	// and is running (created, restarted or reused) — the caller releases the
	// launch lock here so a concurrent launch can pick its slot. Called at
	// most once; not called if setup fails before that point.
	OnContainerUp func()

	Git      GitOptions      // Git identity + commit-attribution policy applied inside the container
	Security SecurityOptions // Read-only/masked paths, host immutability, docker/kernel-surface hardening
	Network  NetworkOptions  // Network isolation + host<->container forwarding (ports, sockets, ssh-agent)
	Context  ContextOptions  // Sandbox-context file injection
	Canaries CanaryOptions   // Decoy files planted in the session user's home
}

// SetupResult contains the result of setup
type SetupResult struct {
	ContainerName          string
	Manager                container.ContainerManager
	NetworkManager         network.NetworkManager
	TimeoutMonitor         *limits.TimeoutMonitor
	Logger                 *logger.SessionLogger
	HomeDir                string
	RunAsRoot              bool
	Image                  string
	ContainerWorkspacePath string            // Path where workspace is mounted inside container (default: /workspace)
	SSHAgentSocketPath     string            // SSH agent socket path in container (empty if not forwarded)
	SocketEnv              map[string]string // env var name -> in-container path for all forwarded sockets
	PortsEnv               map[string]string // env var name -> host port for all published [[ports]]
	PublishedPorts         []PublishedPort   // ports published on the host this session (for the context file)
	Timezone               string            // Resolved timezone applied to the container (empty = UTC)
	HasImmutableProtection bool              // True if host-side immutable attribute was applied to protected paths
	Grants                 *Grants           // Effective reach of the session, for the startup report
	// SecurityAppliedAt is when Setup had applied the security mounts, just
	// before it started the container. Zero when it reused a running one.
	SecurityAppliedAt time.Time
	// Undo reverses this Setup's container start: it removes a created
	// container, stops a restarted or persistent one, and clears the
	// host-side immutable flags. A caller step that fails after Setup
	// returned runs it so the launch does not stay behind.
	Undo Teardown
	// applied is the container's applied config, read at the end of setup
	// (nil if unreadable); the context files and the grants report use it.
	applied *container.AppliedState
	// worktreeWritableHooks is whether setup left a worktree's common-dir
	// hooks writable (git.writable_hooks), decided before the protected-path
	// list is replaced by the effective one (which drops .git/* for a
	// worktree); the grants report's fallback lists the same protections.
	worktreeWritableHooks bool
	// memoryCleared is set when [tool] memory = "fresh" removed the tool's
	// memory for a new session in a reused container; the context says so.
	memoryCleared bool
	// nestedGitScan is the nested git walk Setup started early, consumed by
	// the security mounts.
	nestedGitScan NestedGitScan
}

// TmuxSessionName is the tmux session coi runs the tool in.
func TmuxSessionName(containerName string) string { return "coi-" + containerName }

// TmuxSessionTarget is the tool's tmux session as an exact-match target
// (`-t` for session commands): a bare name also matches any session it
// prefixes, such as a user's "coi-<container>-dev".
func TmuxSessionTarget(containerName string) string { return "=" + TmuxSessionName(containerName) }

// TmuxPaneTarget is the exact-match target of the session's active pane (`-t`
// for pane commands like send-keys and capture-pane).
func TmuxPaneTarget(containerName string) string { return TmuxSessionTarget(containerName) + ":" }

// startSetupNestedGitScan starts the nested git walk, which reads the whole
// tree to a bounded depth, so it overlaps the Incus calls before the security
// mounts. Nothing is started when protection is disabled (the zero value).
func startSetupNestedGitScan(opts SetupOptions) NestedGitScan {
	if opts.WorkspacePath == "" || (opts.Security.Config != nil && opts.Security.Config.DisableProtection) {
		return NestedGitScan{}
	}
	return StartNestedGitScan(opts.WorkspacePath)
}

// Setup initializes a container for a Claude session.
//
// It builds the container up in a fixed sequence of small phases (see
// setup_phases.go), each mutating a shared setupState. The former ~600-line
// body is now this driver plus one method per numbered step. The phases that
// create or start the container register a teardown, and Setup runs it when
// a later step fails or ctx is cancelled (SIGINT/SIGTERM); see
// runSetupPipeline.
func Setup(ctx context.Context, opts SetupOptions) (*SetupResult, error) {
	// Default logger
	if opts.Logger == nil {
		opts.Logger = func(msg string) {
			fmt.Fprintf(os.Stderr, "[setup] %s\n", msg)
		}
	}

	st := &setupState{opts: opts, result: &SetupResult{nestedGitScan: startSetupNestedGitScan(opts)}}

	if err := runSetupPipeline(ctx, st.phases(), st.result); err != nil {
		// Pipeline.Run annotates a failing phase's error as "<phase>: %w". Setup's
		// phases already return user-facing, actionable messages (e.g. "image 'X'
		// not found - run 'coi build' first"), so strip that one layer of phase
		// annotation before returning. A non-phase error such as context
		// cancellation is returned bare (Unwrap yields nil) and passes through.
		if phaseErr := errors.Unwrap(err); phaseErr != nil {
			return nil, phaseErr
		}
		return nil, err
	}

	st.result.Grants = buildGrants(st)
	st.opts.Logger("Container setup complete!")
	return st.result, nil
}

// dockerDaemonJSON is the daemon.json written to containers whose image does
// not ship it (images built before build.sh wrote the same file). It merges
// two concerns:
//   - "group": "code" — preserves the base-image setting that gives the
//     non-root `code` user access to /var/run/docker.sock (also enforced
//     via a systemd socket drop-in written in build.sh). Omitting this
//     regresses non-root Docker access after a container reboot.
//   - "bip" / "default-address-pools" — avoid Docker bridge IP conflicts.
//     Docker's built-in pool (172.17–172.29) overlaps with many corporate
//     VPNs and cloud subnets. The chosen ranges (172.30.x, 172.31.x) sit
//     at the far end of RFC 1918's 172.16.0.0/12 block where conflicts are
//     rare in practice.
const dockerDaemonJSON = `{
  "group": "code",
  "bip": "172.30.0.1/24",
  "default-address-pools": [
    {"base": "172.31.0.0/16", "size": 24}
  ]
}`

// ConfigureDockerDaemon writes /etc/docker/daemon.json inside the container
// to configure bridge CIDRs that don't overlap with the host network. A
// daemon.json that already sets "bip" is kept: the image ships it, and dockerd,
// started on demand, reads it from the start.
func ConfigureDockerDaemon(mgr container.ContainerExecution, logFn func(string)) error {
	cmd := fmt.Sprintf(
		"grep -qs '\"bip\"' /etc/docker/daemon.json || { mkdir -p /etc/docker && printf '%%s' %s > /etc/docker/daemon.json; }",
		container.ShellQuote(dockerDaemonJSON),
	)
	if _, err := mgr.ExecCommand(cmd, container.ExecCommandOptions{Capture: true}); err != nil {
		return fmt.Errorf("write /etc/docker/daemon.json: %w", err)
	}
	logFn("Configured Docker bridge CIDRs (172.30.0.0/24, 172.31.0.0/16)")
	return nil
}

// ErrNotReady is the sentinel wrapped by WaitForReady's timeout error, so
// callers can tell "the window expired" apart from cancellation or probe
// errors (e.g. to attach cause hints — see AnnotateReadyTimeout).
var ErrNotReady = errors.New("container failed to become ready")

// ErrStoppedDuringBoot is the sentinel for a container that stopped while
// WaitForReady was waiting for it, i.e. its start failed. It is reported at once
// with the start log's errors instead of after the whole readiness window.
var ErrStoppedDuringBoot = errors.New("container stopped during boot")

// stoppedConfirmations is how many consecutive "not running" probes make
// WaitForReady give up early, so a single odd status answer can't end a wait.
const stoppedConfirmations = 3

// startLogReader is implemented by *container.Manager; kept out of
// container.ContainerManager so test fakes needn't grow it.
type startLogReader interface {
	StartLogErrors(maxLines int) []string
}

// readyProbeScript succeeds once the container can run a command AND, when
// the image boots systemd, boot has reached sysinit.target.
// systemd-tmpfiles-setup (--remove --boot, `D /tmp`) runs before that target,
// so a command started earlier can have its /tmp files deleted under it.
// The image is told by its /sbin/init, not by PID 1's name: PID 1 is not
// systemd until the container execs it, and is "init" until systemd renames
// itself. Images without systemd need only the exec; a manager that
// answers it is out of early boot (emergency mode, shutdown) is ready too, so
// the wait cannot hang there.
const readyProbeScript = `case "$(readlink -f /sbin/init 2>/dev/null)" in */systemd) ;; *) exit 0 ;; esac
read -r pid1 </proc/1/comm 2>/dev/null; [ "$pid1" = systemd ] || exit 1
command -v systemctl >/dev/null 2>&1 || exit 0
systemctl is-active --quiet sysinit.target && exit 0
systemctl is-system-running 2>/dev/null | grep -qxE 'running|degraded|maintenance|stopping'`

// WaitForReady waits for the container to be ready: running, able to execute
// a command and out of early boot (readyProbeScript). It probes once per
// second for up to maxRetries seconds and honors ctx cancellation between
// probes (a SIGINT-cancelled context stops the wait immediately, so Setup
// tears the container down instead of sleeping out the window). This is the
// single readiness chokepoint for every wait-for-container path (shell, run,
// health probes) — private copies of this loop drift, as coi run's no-sleep
// variant proved.
func WaitForReady(ctx context.Context, mgr container.ContainerManager, maxRetries int, logger func(string)) error {
	return waitForReady(ctx, mgr, time.Duration(maxRetries)*time.Second, readyPollInterval, logger)
}

// readyPollInterval is how often WaitForReady re-probes. It used to be a full
// second, so a container that became ready a moment after the first probe
// (the usual case right after a start) cost almost a second of nothing.
const readyPollInterval = 200 * time.Millisecond

func waitForReady(ctx context.Context, mgr container.ContainerManager, timeout, interval time.Duration, logger func(string)) error {
	defer timing.Start(timing.CatStep, "wait-for-ready")()
	logger("Waiting for container to be ready...")
	start := time.Now()
	deadline := start.Add(timeout)
	nextNote := 5 * time.Second
	notRunning := 0
	for {
		// A probe that passes proves the container is running AND usable, so
		// try it first: on an already-running container that is the only call.
		if _, err := mgr.ExecCommand(readyProbeScript, container.ExecCommandOptions{Capture: true}); err == nil {
			return nil
		}
		// Not usable yet. Surface a real status-query failure (incus down)
		// as an error rather than waiting out the window.
		running, err := mgr.Running()
		if err != nil {
			return fmt.Errorf("failed to check container status: %w", err)
		}
		// Every caller waits on a container it has just started, so one that is
		// not running is not booting slowly: its start failed. Report that now,
		// with the reason from the start log, instead of probing a stopped
		// container until the window runs out.
		if running {
			notRunning = 0
		} else {
			notRunning++
			if notRunning >= stoppedConfirmations {
				return stoppedDuringBootError(mgr)
			}
		}

		// No sleep after the final probe — it would delay the error for
		// nothing.
		if !time.Now().Add(interval).Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
		if waited := time.Since(start); waited >= nextNote {
			logger(fmt.Sprintf("Still waiting... (%ds)", int(waited.Seconds())))
			nextNote += 5 * time.Second
		}
	}

	return fmt.Errorf("%w after %d seconds", ErrNotReady, int(timeout.Seconds()))
}

// stoppedDuringBootError builds the ErrStoppedDuringBoot error, quoting the
// errors of the container's start log when they can be read.
func stoppedDuringBootError(mgr container.ContainerManager) error {
	e := &bootStoppedError{}
	if r, ok := mgr.(startLogReader); ok {
		e.logErrors = r.StartLogErrors(6)
	}
	return e
}

// bootStoppedError is ErrStoppedDuringBoot with the start log errors read
// before the container is gone. Without them it points to the start log,
// unless removed is set: a failed launch deletes the container it created,
// and its log with it.
type bootStoppedError struct {
	logErrors []string
	removed   bool
}

// Error explains the failure and where its cause is.
func (e *bootStoppedError) Error() string {
	const reason = "it is not running, so its start most likely failed"
	switch {
	case len(e.logErrors) > 0:
		return fmt.Sprintf("%v: %s; start log errors:\n  %s", ErrStoppedDuringBoot, reason, strings.Join(e.logErrors, "\n  "))
	case e.removed:
		return fmt.Sprintf("%v: %s; no start log errors could be read before the container was removed", ErrStoppedDuringBoot, reason)
	default:
		return fmt.Sprintf("%v: %s (see `incus info --show-log <container>`)", ErrStoppedDuringBoot, reason)
	}
}

// Unwrap makes errors.Is match ErrStoppedDuringBoot.
func (e *bootStoppedError) Unwrap() error { return ErrStoppedDuringBoot }

// AnnotateReadyTimeout appends a cause hint to a WaitForReady timeout when
// disk I/O limits were active during boot: a low configured rate (e.g.
// read = "100kB") throttles the container's root disk while it is still
// booting and can starve startup past the readiness window — a failure mode
// that otherwise presents as a bare, misleading timeout. Errors other than
// the ErrNotReady timeout (cancellation, probe failures) pass through
// unchanged.
func AnnotateReadyTimeout(err error, limitsCfg *config.LimitsConfig) error {
	if err == nil || limitsCfg == nil || !errors.Is(err, ErrNotReady) {
		return err
	}
	var active []string
	if limitsCfg.Disk.Read != "" {
		active = append(active, "read="+limitsCfg.Disk.Read)
	}
	if limitsCfg.Disk.Write != "" {
		active = append(active, "write="+limitsCfg.Disk.Write)
	}
	if limitsCfg.Disk.Max != "" {
		active = append(active, "max="+limitsCfg.Disk.Max)
	}
	if len(active) == 0 {
		return err
	}
	return fmt.Errorf("%w (note: [limits.disk] %s was active while the container booted — a low disk I/O rate can starve startup past the readiness window)",
		err, strings.Join(active, " "))
}

// DetectCodeUser returns true if the named user account exists inside
// the running container. It is used to decide whether to run sessions
// as `code` or, only when the account is absent, as root — replacing the old broken heuristic
// that matched the image alias literally against "coi-default" and
// misclassified every custom image built from it as a root image.
//
// Implemented on probeCodeUser (shared with ResolveCodeUID): "user not
// present" is recognized by `id`'s own stderr, while incus-level exec
// failures return an error that callers must treat as fatal, never as
// "no code user". See probeCodeUser for the argv-injection defence notes.
func DetectCodeUser(mgr container.ContainerExecution, codeUser string) (bool, error) {
	_, exists, err := probeCodeUser(mgr, codeUser)
	return exists, err
}

// codeUserMissing reports whether a probe error means `id` itself ran and
// said the account doesn't exist — as opposed to an incus-level failure
// (daemon unreachable, container stopped mid-race, permission denied,
// missing binary) that ALSO surfaces as *container.ExitError from the CLI
// exec path, with the same non-zero exit code. The stderr text is the only
// reliable discriminator: `id` (GNU coreutils and busybox alike) says
// "no such user"/"unknown user", incus's own failures say "Error: ...".
// Only a genuine no-such-user may fall back to root — misclassifying an
// infra failure would silently misdirect callers to root's tmux socket,
// the exact #588 failure mode.
func codeUserMissing(err error) bool {
	var exitErr *container.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	stderr := strings.ToLower(exitErr.Stderr)
	return strings.Contains(stderr, "no such user") || strings.Contains(stderr, "unknown user")
}

// probeCodeUser is the ONE code-user probe shared by DetectCodeUser and
// ResolveCodeUID (so their error taxonomies cannot drift): it runs
// `id -u <codeUser>` in the container and returns (uid, true, nil) when the
// account exists, (0, false, nil) when `id` reports it missing, and an error
// for anything else — including incus-level exec failures, which are
// distinguished from "no such user" by stderr (see codeUserMissing).
//
// codeUser is passed as a raw argv entry to `id` rather than interpolated
// into a shell string — defence-in-depth against a maliciously crafted
// [incus] code_user config value: `id` receives it as a single argument and
// reports "no such user"; the shell never sees it.
func probeCodeUser(mgr container.ContainerExecution, codeUser string) (int, bool, error) {
	out, err := mgr.ExecArgsCapture(
		[]string{"id", "-u", codeUser},
		container.ExecCommandOptions{Capture: true},
	)
	if err != nil {
		if codeUserMissing(err) {
			return 0, false, nil
		}
		return 0, false, err
	}
	uid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return 0, false, fmt.Errorf("unexpected `id -u %s` output %q: %w", codeUser, out, err)
	}
	return uid, true, nil
}

// ResolveCodeUID returns the UID the container's code user ACTUALLY has,
// probed from the container itself, or root (0) when the account doesn't
// exist — images without a code user run their sessions, and therefore
// their tmux server, as root. Callers that must talk to a session's
// per-user resources (e.g. the tmux socket at /tmp/tmux-<uid>, #588) need
// this rather than the config-derived container.CodeUID: after an
// in-container remap (RemapContainerUser / [incus] code_uid) the
// two can differ. Note the probe uses the CURRENT config's code_user NAME,
// so it resolves cross-config UID variance but not a container created
// under a different [incus] code_user name (custom-image corner case —
// such containers probe as "no user" and resolve to root).
func ResolveCodeUID(mgr container.ContainerExecution, codeUser string) (int, error) {
	uid, exists, err := probeCodeUser(mgr, codeUser)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil // no code user: sessions run as root
	}
	return uid, nil
}

// restartStoppedContainer reconciles and restarts a stopped, reusable container
// (persistent or explicit --container). It re-runs the same workspace-mount and
// security-device setup a fresh launch uses (issue #610) and applies the boot
// network block; it mutates result (workspace path, immutable flag) and
// opts.Security.ProtectedPaths in place. Extracted verbatim from Setup.
func restartStoppedContainer(ctx context.Context, result *SetupResult, opts *SetupOptions, containerName string) error {
	if err := RefuseMovedMountSources(containerName, MountSourcesRemedy(containerName, opts.ContainerName != "")); err != nil {
		return err
	}
	opts.Logger("Starting existing container...")
	// Strip stale port devices while STOPPED: they would re-bind
	// their old host ports at start (colliding with the preflight
	// below, or failing the start outright if another process took
	// a port meanwhile). The current plan is re-published later.
	RemoveStalePortDevices(result.Manager, opts.Logger)
	// Reconcile the workspace-sourced security devices against the
	// CURRENT workspace BEFORE start (issue #610). A protect-*/mask-*/
	// gitc-* device attached at first launch keeps its original host
	// source; if that source was removed while the container was stopped,
	// Incus rejects the container at start-validation with "Missing
	// source path" and no fresh coi invocation self-heals it. Strip those
	// devices and re-run the SAME security setup a fresh launch uses, so
	// materialization / symlink-rejection / type handling all come from
	// one place and protection matches the current workspace.
	reuseCWP := result.Manager.GetWorkspacePath()
	result.ContainerWorkspacePath = reuseCWP
	reuseLayout, reuseWtErr := ResolveGitWorktree(opts.WorkspacePath)
	if reuseWtErr != nil {
		// The layout also feeds the shift decision below; losing it
		// silently would drop the common dir's vote (#683).
		opts.Logger(fmt.Sprintf("Warning: git worktree not resolved (%v); its git dirs are skipped by the UID-mapping check and git commands may fail in the container", reuseWtErr))
	}
	reuseWritableHooks := !containsGitHooksPath(opts.Security.ProtectedPaths)
	result.worktreeWritableHooks = reuseWritableHooks
	secDevices := NewSecurityDeviceReconciler(result.Manager, opts.Logger)
	// Reconcile the kernel-surface policy while the container is stopped —
	// the only window where security.nesting and security.syscalls.deny can
	// change — so a persistent container converges to the CURRENT
	// [container] docker / [security] reduce_kernel_surface config. Skipped
	// entirely for an explicit --container attach ("use it as it is"), and a
	// no-op when the config already matches, so a user-managed container's own
	// instance config is never clobbered. Fail-closed: abort rather than boot a
	// container whose hardening could not be brought to the desired state.
	if opts.ContainerName == "" {
		changed, err := container.ReconcileKernelSurfacePolicy(result.ContainerName, hardeningPolicyFrom(opts))
		if err != nil {
			return fmt.Errorf("could not reconcile docker/kernel-hardening settings: %w", err)
		}
		if changed {
			// Never silent: this rewrite also resets any manual `incus config
			// set` hardening (e.g. a hand-added syscall deny) back to policy.
			opts.Logger("Reconciled docker/kernel-hardening settings to the current config (any manual security.nesting/syscalls overrides were reset)")
		}
		if err := ReconcileLimits(result.ContainerName, opts.IncusProject, opts.LimitsConfig, opts.Logger); err != nil {
			return err
		}
		if err := ReconcileNICSecurity(result.ContainerName, networkMode(opts.Network.Config), opts.Logger); err != nil {
			return err
		}
		if err := ApplyNICEgressLimit(result.ContainerName, EgressRate(opts.LimitsConfig)); err != nil {
			return err
		}
	}
	// Decide the shift flag the same way a fresh launch does (issue
	// #685). The old `!opts.DisableShift` ignored both cases that turn
	// shift off at first launch — a host/code UID mismatch and a
	// Colima/Lima guest that maps UIDs itself — so every reuse re-added
	// the protect-* devices with shift=true. On a container the #678
	// fallback had already converted to raw.idmap that re-armed the
	// exact configuration whose start failure caused the conversion,
	// once per session. ResolveReuseUIDMapping additionally converts
	// creation-time shift=true devices when the decision is raw.idmap
	// (#683 — a pre-upgrade container on OrbStack ≥2.2.2 never hits
	// the start failure the reactive fallback keys on).
	//
	// The decision deliberately sees the UNGATED mount config: on
	// reuse, mount devices persist from creation regardless of
	// current trust (the 4.6 gate below only warns), so the
	// currently-declared mounts are the closest available stand-in
	// for the devices actually attached. Trust-gating the vote
	// would be both unsafe and pointless here: a mount whose trust
	// was revoked after creation is still attached and its
	// filesystem still matters, while the only influence any path
	// has on the vote is flipping toward raw.idmap — whose value
	// derives from host/code UIDs, never from the path — so an
	// untrusted entry cannot inject anything.
	reuseSources := MountSources(opts.WorkspacePath, opts.MountConfig, WorktreeSources(reuseLayout)...)
	reuseUseShift := ResolveReuseUIDMapping(containerName, reuseSources, opts.DisableShift, opts.Logger)
	// A named session (session_name) can be reused from a different
	// workspace location than the container was created with — the
	// persisted workspace device then points at the old source and
	// must be replaced before the security mounts derive their
	// overlays from the container-side workspace path.
	// An EXPLICIT --container is exempt: it means "enter that
	// container as it is" — rebinding its workspace to whatever
	// directory the caller happens to be in would both break the
	// testing flow and silently mount an unintended directory
	// (e.g. $HOME) read-write into the container.
	// From here to the start, the workspace remount and the security devices
	// are collected and applied in one Incus update (deviceBatch) instead of a
	// remove/add round trip per device. The stale-source removals above already
	// ran, before the kernel-surface and limits config changes (#610).
	batch := newDeviceBatch(result.Manager, opts.Logger)
	secDevices.ContainerManager = batch
	if opts.ContainerName == "" {
		if cwp, moved, remountErr := RemountMovedWorkspace(batch, opts.WorkspacePath, opts.PreserveWorkspacePath, reuseLayout, reuseUseShift, opts.Logger); remountErr != nil {
			return remountErr
		} else if moved {
			reuseCWP = cwp
			result.ContainerWorkspacePath = cwp
		}
	}
	if opts.ContainerName == "" {
		if err := AttachMissingToolDataMounts(result.Manager, opts.MountConfig, reuseUseShift, opts.Logger); err != nil {
			return err
		}
	}
	reusePaths, reuseImmutable, reuseErr := applySessionSecurity(secDevices, *opts, reuseCWP, reuseUseShift, reuseLayout, reuseWritableHooks, containerName, result.nestedGitScan)
	secDevices.Finish()
	opts.Security.ProtectedPaths = reusePaths
	if reuseImmutable {
		result.HasImmutableProtection = true
	}
	if reuseErr != nil {
		return reuseErr
	}
	if err := batch.Flush(); err != nil {
		return err
	}
	result.SecurityAppliedAt = time.Now()
	// Reuse gets the same start fallbacks as a fresh launch and as
	// run's persistent reuse (internal/cli/run.go): a persistent
	// container may carry security.idmap.isolated, and its disk devices
	// only materialize at start, so an idmap-incompatible mount fails
	// right here with nothing to catch it (#685).
	if err := StartWithAddressRetry(ctx, result.ContainerName, container.StartWithIsolationFallback, opts.Logger); err != nil {
		return fmt.Errorf("failed to start container: %w", err)
	}
	// Block network immediately: a previous session's AI agent may have
	// planted startup scripts (systemd units, cron jobs, shell hooks) that
	// would otherwise phone home during the boot window before
	// SetupForContainer installs proper isolation rules.
	return applyBootIsolation(result, opts)
}

// applyBootIsolation blocks the container's network right after its start,
// until SetupForContainer installs the real isolation rules: a malicious
// base image runs something on init, and a previous session may have planted
// startup scripts that run at every boot. Fail closed in restricted/allowlist
// mode — stop the just-started container rather than leave an unprotected
// boot window. Open mode opts into unrestricted egress, so a failure there
// only warns.
func applyBootIsolation(result *SetupResult, opts *SetupOptions) error {
	if opts.Network.Config == nil {
		return nil
	}
	if err := network.ApplyBootIsolation(result.ContainerName, opts.Network.Config.Mode); err != nil {
		if !opts.Network.Config.Mode.IsOpen() {
			_ = result.Manager.Stop(true)
			return fmt.Errorf("boot network block failed in %s mode; stopped container to avoid an unprotected boot window: %w", opts.Network.Config.Mode, err)
		}
		opts.Logger(fmt.Sprintf("Warning: boot block not applied (open mode): %v", err))
	} else {
		opts.Logger("Boot network block applied (lifted after isolation rules are set up)")
	}
	return nil
}

// containerInitConfig returns setup's `incus init` config keys for a fresh
// container, in the `key=value` format Manager.InitConfig carries: the
// workspace, persistence and mount-source keys ride on init, so a launch pays
// no extra Incus call for them.
func containerInitConfig(opts *SetupOptions) []string {
	config := container.ProtectionInitConfig(opts.Persistent, opts.DeleteProtection)
	if opts.WorkspacePath != "" {
		config = append(config, WorkspaceConfigKey+"="+opts.WorkspacePath)
	}
	if kv := MountSourcesInitConfig(opts.MountConfig); kv != "" {
		config = append(config, kv)
	}
	return config
}

// createAndStartContainer creates a fresh container (init), mounts the
// workspace + configured/worktree/security devices, applies limits and the
// pre-boot hardening, starts it, and applies the boot network block. It mutates
// result and opts.Security.ProtectedPaths in place. Extracted verbatim from Setup.
func createAndStartContainer(ctx context.Context, result *SetupResult, opts *SetupOptions, image, containerName string) error {
	opts.Logger(fmt.Sprintf("Creating container from %s...", image))
	// Create container without starting it (init). Honor the configured
	// storage pool ([container] storage_pool) the same way the run pipeline
	// does via `-s <pool>` — otherwise `coi shell` silently lands on the
	// Incus default pool (#726). An empty pool means "use the default".
	// The kernel-surface policy (Docker/nesting support and/or syscall denies
	// per [container] docker and [security] reduce_kernel_surface) and the
	// disabled guest API (FLAWS Finding 3) are set at creation, before first
	// boot.
	policy := hardeningPolicyFrom(opts)
	if policy.DockerEnabled() {
		opts.Logger("Enabling Docker support...")
	} else {
		opts.Logger("Docker support disabled; applying kernel-surface hardening...")
	}
	initArgs := container.InitArgs(image, result.ContainerName, opts.StoragePool, false, containerInitConfig(opts), policy)
	var limitOpts limits.ApplyOptions
	if opts.LimitsConfig.HasAny() {
		limitOpts = LimitsApplyOptions(result.ContainerName, opts.IncusProject, opts.LimitsConfig)
		pairs, err := limits.InitConfigPairs(limitOpts)
		if err != nil {
			return fmt.Errorf("failed to apply resource limits: %w", err)
		}
		for _, kv := range pairs {
			initArgs = append(initArgs, "-c", kv)
		}
	}
	// Restricted/allowlist: the eth0 anti-spoofing keys and the IPv6 sysctls
	// ride on init. A refused key fails the whole init, so then create the
	// container without them and set them one by one below, which reports the
	// failure as it does for a container created without them.
	preBootAtInit := NICSecurityRequired(networkMode(opts.Network.Config)) &&
		container.IncusExecQuiet(append(initArgs, container.PreBootInitArgs()...)...) == nil
	if !preBootAtInit {
		if err := container.IncusExec(initArgs...); err != nil {
			return fmt.Errorf("failed to create container: %w", err)
		}
	}

	// Fail closed BEFORE first boot when an attached Incus profile pins a key
	// the policy needs unset: the instance-local values written at init cannot
	// override profile config, and booting anyway would silently defeat the
	// requested hardening. The create-container phase's teardown removes the
	// container init above created when this fails.
	if err := container.VerifyKernelSurfacePolicy(result.ContainerName, policy); err != nil {
		return err
	}

	// Detect a git worktree checkout (.git is a file whose real git internals
	// live outside the workspace) BEFORE the UID-mapping decision: the common
	// dir is mounted as its own shift-carrying disk device, so its filesystem
	// must vote on that decision too (#683). A valid layout forces
	// preserve-path so git's pointers resolve identically host<->container,
	// and its external git dirs are mounted + protected below (issue #533). A
	// pointer that fails the safety guard is not mounted; git fails loudly
	// rather than exposing a mis-pointed dir.
	worktreeLayout, wtErr := ResolveGitWorktree(opts.WorkspacePath)
	if wtErr != nil {
		opts.Logger(fmt.Sprintf("Warning: git worktree not mounted (%v); git commands may fail in the container", wtErr))
	}
	worktreeWritableHooks := !containsGitHooksPath(opts.Security.ProtectedPaths)
	result.worktreeWritableHooks = worktreeWritableHooks

	// Configure UID/GID mapping for the workspace bind mount. Shared with
	// the run pipeline via ConfigureUIDMapping so both honor Colima/Lima
	// auto-detection AND set raw.idmap on any host-UID/code-UID mismatch
	// (issue #530).
	// Shell path sets raw.idmap before its own start (below), so the
	// idmapApplied signal is not needed for the workspace mount itself — but it
	// gates a per-mount shift=true override, which is mutually exclusive with
	// raw.idmap (#604).
	useShift, rawIdmapActive, err := ConfigureUIDMapping(result.ContainerName, MountSources(opts.WorkspacePath, opts.MountConfig, WorktreeSources(worktreeLayout)...), opts.DisableShift, opts.Logger)
	if err != nil {
		// Fail fast (#838): the workspace can't be UID-mapped and would be
		// unwritable — better a clear error than a silently broken session.
		return err
	}

	// Determine container mount path - either /workspace (default) or same as host path
	preserveWorkspace := opts.PreserveWorkspacePath || worktreeLayout != nil
	containerWorkspacePath := "/workspace"
	if preserveWorkspace {
		// Validate that the path doesn't conflict with critical system directories.
		if WorkspaceUnderSystemDir(opts.WorkspacePath) {
			if worktreeLayout != nil {
				// Can't preserve the path, so the worktree's git pointers can't
				// resolve and its internals can't be protected — fail closed.
				return fmt.Errorf("git worktree workspace %q is under a system directory; cannot preserve its host path to mount git internals safely", opts.WorkspacePath)
			}
			opts.Logger(fmt.Sprintf("Warning: preserve_workspace_path requested for %q conflicts with system directories; using /workspace instead", opts.WorkspacePath))
		} else {
			containerWorkspacePath = filepath.Clean(opts.WorkspacePath)
			opts.Logger(fmt.Sprintf("Adding workspace mount: %s -> %s (preserving host path)", opts.WorkspacePath, containerWorkspacePath))
		}
	}
	if containerWorkspacePath == "/workspace" && !preserveWorkspace {
		opts.Logger(fmt.Sprintf("Adding workspace mount: %s -> %s", opts.WorkspacePath, containerWorkspacePath))
	}
	result.ContainerWorkspacePath = containerWorkspacePath
	batch := newDeviceBatch(result.Manager, opts.Logger)
	if err := batch.MountDisk("workspace", opts.WorkspacePath, containerWorkspacePath, useShift, false); err != nil {
		return fmt.Errorf("failed to add workspace device: %w", err)
	}
	// Mount the worktree's external git common dir (read-write, at its host path)
	// so git resolves; its RCE sinks are re-covered read-only after the security
	// mounts below (issue #533).
	if worktreeLayout != nil {
		if err := MountGitWorktreeDirs(batch, worktreeLayout, useShift); err != nil {
			return fmt.Errorf("failed to mount git worktree dirs: %w", err)
		}
		opts.Logger(fmt.Sprintf("Mounted git worktree common dir (read-write): %s", worktreeLayout.CommonDir))
	}

	// Mount all configured directories
	if err := setupMounts(batch, opts.MountConfig, useShift, rawIdmapActive, opts.Logger); err != nil {
		return err
	}

	// Protect security-sensitive paths (read-only mounts), extend protection to a
	// worktree's external git common dir, apply the host-immutable belt, and mask
	// secret paths — all via applySessionSecurity, the single implementation shared
	// with the reuse/restart reconcile below (issue #610). Must be added after the
	// workspace mount for the overlays to layer on top.
	effectivePaths, hasImmutable, secErr := applySessionSecurity(batch, *opts, containerWorkspacePath, useShift, worktreeLayout, worktreeWritableHooks, containerName, result.nestedGitScan)
	// Adopt the expanded list as the canonical protected set so downstream
	// consumers (the SANDBOX_CONTEXT.md "Protected paths" listing built from
	// opts.Security.ProtectedPaths below) reflect what was actually mounted, including the
	// per-worktree configs.
	opts.Security.ProtectedPaths = effectivePaths
	if hasImmutable {
		result.HasImmutableProtection = true
	}
	if secErr != nil {
		return secErr
	}
	if err := batch.Flush(); err != nil {
		return err
	}
	result.SecurityAppliedAt = time.Now()

	// Root disk limits before starting; the instance limits rode on init.
	if opts.LimitsConfig.HasAny() {
		if err := limits.ApplyDiskLimits(limitOpts); err != nil {
			return fmt.Errorf("failed to apply resource limits: %w", err)
		}
	}

	// Isolate UID/GID namespace so each container gets a unique host-side UID
	// range, preventing cross-container file access via shared host UIDs.
	// Non-fatal: some environments (nested containers, CI runners) don't have
	// enough subuid/subgid space. The fallback at start time handles this.
	// Kept out of `incus init` and its own call: Incus checks the subuid space
	// when the key is written, and that failure must not abort the creation
	// or take other keys with it.
	idmapIsolated := false
	if err := container.IsolateUIDNamespace(result.ContainerName); err != nil {
		opts.Logger(fmt.Sprintf("Warning: UID namespace isolation unavailable: %v", err))
	} else {
		idmapIsolated = true
	}

	// Harden the bridge NIC against egress-isolation bypass: anti-spoof the
	// source IP/MAC (so saddr-keyed nft rules can't be dodged) and isolate the
	// bridge port (so the container can't reach sibling containers at L2).
	// Fail closed in restricted/allowlist mode: without it a second source IP
	// bypasses every egress rule. Open mode degrades to a warning.
	if !preBootAtInit {
		if err := EnableNICSecurity(result.ContainerName, networkMode(opts.Network.Config), opts.Logger); err != nil {
			return err
		}
	}
	// Cap the traffic leaving the session (host-side policer on the NIC).
	// Fatal in every mode: a session told to be capped never starts uncapped.
	if err := CapNewInstanceEgress(result.ContainerName, EgressRate(opts.LimitsConfig)); err != nil {
		return err
	}

	// For restricted/allowlist modes, disable IPv6 from the kernel's first
	// instant so there is no IPv6 egress window before the host-side ip6 drop
	// is installed. Open mode opts into unrestricted egress, so skip it.
	if opts.Network.Config != nil && !opts.Network.Config.Mode.IsOpen() {
		if !preBootAtInit {
			if err := container.DisableIPv6AtBoot(result.ContainerName); err != nil {
				opts.Logger(fmt.Sprintf("Warning: pre-boot IPv6 disable not applied: %v", err))
			}
		}
		// With IPv6 disabled, keep systemd-networkd from wedging on it (#548).
		if err := container.ConfigureNetworkdIPv4Only(result.ContainerName); err != nil {
			opts.Logger(fmt.Sprintf("Warning: networkd IPv4-only config not applied: %v", err))
		}
	}

	// Block privileged containers — they defeat all isolation
	if err := container.CheckNotPrivileged(result.ContainerName); err != nil {
		return err
	}

	// Now start the container
	opts.Logger("Starting container...")
	if idmapIsolated {
		if err := StartWithAddressRetry(ctx, result.ContainerName, container.StartWithIsolationFallback, opts.Logger); err != nil {
			return fmt.Errorf("failed to start container: %w", err)
		}
	} else {
		// Isolation was never set, so the isolation fallback has nothing to
		// unset — but the #678 idmapped-mount failure is orthogonal to it and
		// hits this branch just the same (#685).
		if err := StartWithAddressRetry(ctx, result.ContainerName, container.StartWithIdmapFallback, opts.Logger); err != nil {
			return fmt.Errorf("failed to start container: %w", err)
		}
	}
	// Block network immediately after first boot as well: defence-in-depth
	// against a malicious base image that runs something on init.
	return applyBootIsolation(result, opts)
}

// injectSandboxContext builds the tool.ContextInfo from the resolved session
// facts, injects ~/SANDBOX_CONTEXT.md (and the optional .json companion), and
// returns the rendered context content for the auto-context step. Extracted
// verbatim from Setup's phase-12 block.
func sandboxContextOps(result *SetupResult, opts SetupOptions) (string, []guestOp, tool.ContextInfo) {
	ctxInfo := contextInfoFor(result, opts)
	contextContent := resolveContextContent(ctxInfo, opts.Context.FilePath, opts.Logger)
	var ops []guestOp
	if op, err := contextFileOp(ctxInfo, opts.Context.FilePath, result.HomeDir, opts.Logger); err != nil {
		opts.Logger(fmt.Sprintf("Warning: Failed to inject context file: %v", err))
	} else {
		ops = append(ops, op)
	}
	// Machine-readable companion for programmatic consumers (#705), enabled
	// by default. Written from ctxInfo (the real facts) unless [tool]
	// context_json_file provides a custom JSON to inject verbatim; disable
	// entirely with context_json = false.
	if config.BoolVal(opts.Context.JSON) {
		if op, err := contextJSONFileOp(ctxInfo, opts.Context.JSONFilePath, result.HomeDir, opts.Logger); err != nil {
			opts.Logger(fmt.Sprintf("Warning: Failed to inject context JSON file: %v", err))
		} else {
			ops = append(ops, op)
		}
	}
	return contextContent, ops, ctxInfo
}

// contextInfoFor builds the tool.ContextInfo from the resolved session facts.
// Shared by the sandbox context files and the startup grants report, so the
// agent and the user are told the same thing.
func contextInfoFor(result *SetupResult, opts SetupOptions) tool.ContextInfo {
	networkMode := ""
	var allowedPorts []int
	var dnsServers, allowedDomains []string
	if opts.Network.Config != nil {
		networkMode = string(opts.Network.Config.Mode)
		allowedPorts = opts.Network.Config.AllowedPorts
		dnsServers = opts.Network.Config.DNSServers
		allowedDomains = opts.Network.Config.AllowedDomains
	}
	// Check if GH_TOKEN or GITHUB_TOKEN is among forwarded env vars
	ghAuthenticated := false
	for _, name := range opts.Context.ForwardedEnvVars {
		if name == "GH_TOKEN" || name == "GITHUB_TOKEN" {
			ghAuthenticated = true
			break
		}
	}

	toolName := "AI coding tool"
	if opts.Tool != nil {
		toolName = opts.Tool.Name()
	}

	var extraMounts []tool.MountInfo
	if opts.MountConfig != nil {
		for _, m := range opts.MountConfig.Mounts {
			extraMounts = append(extraMounts, tool.MountInfo{ContainerPath: m.ContainerPath})
		}
	}

	var cpuLimit, memoryLimit, maxDuration string
	tmpMaxSize, tmpMaxAge := container.DefaultTmpMaxSize, container.DefaultTmpMaxAge
	if opts.LimitsConfig != nil {
		cpuLimit = opts.LimitsConfig.CPU.Count
		memoryLimit = opts.LimitsConfig.Memory.Limit
		maxDuration = opts.LimitsConfig.Runtime.MaxDuration
		if s := opts.LimitsConfig.Disk.TmpMaxSize; s != "" {
			tmpMaxSize = s
		}
		if a := opts.LimitsConfig.Disk.TmpMaxAge; a != "" {
			tmpMaxAge = a
		}
	}

	// Read profile context file content if configured
	var profileContext string
	if opts.Context.ProfileFile != "" {
		data, err := os.ReadFile(opts.Context.ProfileFile)
		if err != nil {
			opts.Logger(fmt.Sprintf("Warning: Failed to read profile context file %s: %v", opts.Context.ProfileFile, err))
		} else {
			profileContext = string(data)
			opts.Logger(fmt.Sprintf("Loaded profile context from %s", opts.Context.ProfileFile))
		}
	}

	return tool.ContextInfo{
		WorkspacePath:      result.ContainerWorkspacePath,
		HomeDir:            result.HomeDir,
		Persistent:         opts.Persistent,
		MemoryCleared:      result.memoryCleared,
		NetworkMode:        networkMode,
		AllowedPorts:       allowedPorts,
		DNSServers:         dnsServers,
		AllowedDomains:     allowedDomains,
		SSHAgentForwarded:  result.SSHAgentSocketPath != "",
		RunAsRoot:          result.RunAsRoot,
		ProtectedPaths:     opts.Security.ProtectedPaths,
		ProtectedBranches:  opts.Git.ProtectedBranches,
		GHCLIAuthenticated: ghAuthenticated,
		ForwardedEnvVars:   opts.Context.ForwardedEnvVars,
		Timezone:           result.Timezone,
		ExtraMounts:        extraMounts,
		PublishedPorts:     publishedPortInfos(result.PublishedPorts),
		CPULimit:           cpuLimit,
		MemoryLimit:        memoryLimit,
		MaxDuration:        maxDuration,
		TmpMaxSize:         tmpMaxSize,
		TmpMaxAge:          tmpMaxAge,
		ToolName:           toolName,
		ContainerName:      result.ContainerName,
		ProfileContext:     profileContext,
		DockerUnavailable:  dockerUnavailable(result, opts),
		SudoUnavailable:    opts.Security.NoSudo,
	}
}

// injectSandboxContextFiles writes ~/SANDBOX_CONTEXT.md, the optional .json,
// and (when [tool] auto_context is on and the tool has one) the tool's native
// auto-load file, all in ONE exec. Runs for both new and resumed sessions so
// dynamic info stays current.
//
// preOps run first and postOps last in the same exec (other steps' work); the
// combined output is returned so their callers can report what happened,
// along with the context facts the files were written from.
func injectSandboxContextFiles(result *SetupResult, opts SetupOptions, preOps, postOps []guestOp) (string, tool.ContextInfo) {
	contextContent, contextOps, ctxInfo := sandboxContextOps(result, opts)
	ops := append(append([]guestOp{}, preOps...), contextOps...)

	if opts.Tool != nil && config.BoolVal(opts.Context.Auto) && contextContent != "" {
		if acf, ok := opts.Tool.(tool.ToolWithAutoContextFile); ok && acf.AutoContextFile() != "" {
			if op, err := autoContextFileOp(result.Manager, acf, contextContent, result.HomeDir, opts.Logger); err != nil {
				opts.Logger(fmt.Sprintf("Warning: Failed to inject auto-context file: %v", err))
			} else {
				ops = append(ops, op)
			}
		}
	}
	ops = append(ops, postOps...)
	if len(ops) == 0 {
		return "", ctxInfo
	}
	out, err := runGuestOpsOutput(result.Manager, ops, container.ExecCommandOptions{})
	if err != nil {
		opts.Logger(fmt.Sprintf("Warning: Failed to write sandbox context files: %v", err))
		return out, ctxInfo
	}
	for _, op := range ops {
		if op.write != nil {
			opts.Logger(fmt.Sprintf("Context file injected at %s", op.write.path))
		}
	}
	return out, ctxInfo
}

// dockerUnavailable follows the container's nesting when setup read it (a
// reused container keeps what it was created with, and an Incus profile can
// set it), else the hardening policy config asks for.
func dockerUnavailable(result *SetupResult, opts SetupOptions) bool {
	if result != nil && result.applied != nil {
		// Docker needs nesting, and can't run under reduce_kernel_surface's
		// syscall denies (which win over docker in coi's own policy).
		return !result.applied.Nesting || result.applied.KernelSurfaceDenied
	}
	return !hardeningPolicyFrom(&opts).DockerEnabled()
}

// RemapContainerUser remaps the container's `code` user to a non-default
// [incus] code_uid (groupmod+usermod), then best-effort chowns its home.
// usermod's home-ownership walk may exit non-zero against a read-only mount
// even though the passwd change committed, so the UID is re-probed before
// treating the failure as fatal. walkWording is the calling launch path's
// wording for that committed-but-noisy walk, so each path keeps its own
// warning text.
func RemapContainerUser(mgr container.ContainerExecution, logger func(string), walkWording string) error {
	logger(fmt.Sprintf("Remapping user %s from UID 1000 to %d...", container.CodeUser, container.CodeUID))
	remapCmd := fmt.Sprintf(
		"groupmod -g %d %s && usermod -u %d -g %d %s",
		container.CodeUID, container.CodeUser,
		container.CodeUID, container.CodeUID, container.CodeUser,
	)
	if _, err := mgr.ExecCommand(remapCmd, container.ExecCommandOptions{Capture: true}); err != nil {
		// usermod -u, even without -m, walks the home directory chowning
		// files it finds owned by the old UID — that walk hits any
		// read-only mount already living under /home/<code> (protected
		// paths, [[mounts]] entries; disk devices attach pre-start per
		// #534) and usermod exits non-zero (E_HOMEDIR) despite the passwd
		// update having already been committed. Don't trust the exit code
		// alone: probe whether the account really did move to the target
		// UID before treating this as fatal. groupmod ran first in the
		// chain and usermod commits uid+gid in the same passwd write, so
		// a confirmed UID implies the full remap landed.
		actualUID, _, probeErr := probeCodeUser(mgr, container.CodeUser)
		if probeErr != nil || actualUID != container.CodeUID {
			return fmt.Errorf("failed to remap user %s to UID %d: %w", container.CodeUser, container.CodeUID, err)
		}
		logger("Warning: UID/GID remap for " + container.CodeUser + " succeeded but " + walkWording + ": " + err.Error())
	}
	// The home-ownership sweep is best-effort, separately from the remap
	// itself: a read-only mount under /home/<code> makes chown -R exit
	// non-zero after fixing everything it could, which must not abort the
	// launch. Keeping it OUT of the fatal && chain also means it still runs
	// when usermod exited non-zero above — fused, the chain would skip it
	// and leave writable home files owned by the old UID (the code user
	// unable to write its own dotfiles).
	chownCmd := fmt.Sprintf("chown -R %s:%s /home/%s", container.CodeUser, container.CodeUser, container.CodeUser)
	if _, err := mgr.ExecCommand(chownCmd, container.ExecCommandOptions{Capture: true}); err != nil {
		logger(fmt.Sprintf("Warning: could not chown all of /home/%s after UID remap (a read-only mount under it is expected to fail): %v", container.CodeUser, err))
	}
	return nil
}

// configureGitIdentity locks the commit identity read-only when git.readonly
// is set with a complete identity (fail-closed), otherwise installs the
// useConfigOnly guard and writes the identity. Extracted verbatim from Setup
// (§6.6). Also installs the [git] strip_attribution hook (#788): on the
// readonly path core.hooksPath rides inside the mounted gitconfig (a live
// `git config --global` would fail read-only), on the writable path the hook
// setup writes it itself.
func configureGitIdentity(ctx context.Context, result *SetupResult, opts SetupOptions) error {
	// identityLock is the "make the identity unoverridable" intent. It currently
	// equals readonlyLock (git.readonly) — the two enforcement layers below key
	// off this one binding, so a future [git] enforce_identity that turns them on
	// WITHOUT the heavyweight whole-gitconfig read-only mount is a one-line change.
	readonlyLock := opts.Git.Readonly && opts.Git.Identity.Complete()
	identityLock := readonlyLock
	guardBranches := opts.Git.ProtectedBranches
	guardOn := len(guardBranches) > 0
	// core.hooksPath must be installed whenever ANY hook policy is active: the
	// strip hook, the identity re-stamp hook, or the branch guard (all share the
	// one hook directory).
	hooksPath := ""
	if opts.Git.StripAttribution || identityLock || guardOn {
		hooksPath = GitHooksDir
	}
	if readonlyLock {
		if err := SetupGitIdentityReadonly(result.Manager, result.HomeDir, opts.Git.Identity, hooksPath); err != nil {
			return fmt.Errorf("git.readonly: could not lock the commit identity read-only: %w", err)
		}
		opts.Logger("Git identity locked read-only (git.readonly): " + result.HomeDir + "/.gitconfig cannot be changed in-container")
	} else {
		if opts.Git.Readonly {
			opts.Logger("Warning: git.readonly is set but no identity is resolvable — set [git] name/email (or enable seed_host_identity); nothing to lock")
		}
		// Guard + identity + (when any hook policy is on) the hooks, in one exec.
		SetupWritableGitConfig(result.Manager, result.HomeDir, opts.Git.Identity, opts.Git.StripAttribution, opts.Git.StripAttributionPatterns, identityLock, guardBranches, opts.Logger)
	}
	if readonlyLock && (opts.Git.StripAttribution || identityLock || guardOn) {
		// The hook dir is needed on every hook path; core.hooksPath is written
		// live only on the writable path (the readonly mount already carries it).
		SetupGitHooks(result.Manager, result.HomeDir, opts.Git.Identity, opts.Git.StripAttribution, opts.Git.StripAttributionPatterns, identityLock, false, guardBranches, opts.Logger)
	}
	// Layer 1: pin GIT_AUTHOR_*/GIT_COMMITTER_* as container-level env so `-c
	// user.*` overrides lose without rewriting history. No-op (and unsets stale
	// keys) when the identity isn't locked.
	ApplyGitIdentityContainerEnv(ctx, result.ContainerName, opts.Git.Identity, identityLock, opts.Logger)
	return nil
}

// phases lists Setup's pipeline in order.
func (st *setupState) phases() []Phase {
	return []Phase{
		phase("resolve-name", st.phaseResolveName),
		phase("validate-bedrock", st.phaseValidateBedrock),
		phase("ensure-bridge", st.phaseEnsureBridge),
		phase("resolve-image", st.phaseResolveImage),
		phase("reconcile-existing", st.phaseReconcileExisting),
		phase("filter-trusted", st.phaseFilterTrusted),
		phase("preflight-ports", st.phasePreflightPorts),
		phase("create-container", st.phaseCreateContainer),
		phase("container-up", st.phaseContainerUp),
		phase("wait-ready", st.phaseWaitReady),
		phase("configure-docker-bridge", st.phaseConfigureDockerBridge),
		phase("size-tmpfs", st.phaseSizeTmpfs),
		phase("detect-user", st.phaseDetectUser),
		phase("remap-uid", st.phaseRemapUID),
		phase("sudo-policy", st.phaseSudoPolicy),
		phase("configure-git", st.phaseConfigureGit),
		phase("claude-settings", st.phaseClaudeSettings),
		phase("configure-timezone", st.phaseConfigureTimezone),
		phase("wait-address", st.phaseWaitAddress),
		phase("forward-sockets", st.phaseForwardSockets),
		phase("publish-ports", st.phasePublishPorts),
		phase("start-timeout-monitor", st.phaseStartTimeoutMonitor),
		phase("setup-network", st.phaseSetupNetwork),
		phase("resume-restore", st.phaseResumeRestore),
		phase("session-mark", st.phaseSessionMark),
		phase("mounts-context-path", st.phaseMountsAndContextPath),
		phase("setup-cli-config", st.phaseSetupCLIConfig),
		phase("install-skills", st.phaseInstallSkills),
		phase("apply-tool-env", st.phaseApplyToolEnv),
		phase("setup-credentials", st.phaseSetupCredentials),
		phase("inject-context", st.phaseInjectContext),
	}
}
