package config

import (
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"sort"
	"time"
)

// ValidateNetworkHosts checks that [[network.hosts]] entries are structurally
// sound: each has a valid IPv4 address and at least one syntactically valid
// hostname. Mode-dependent rules (refusing metadata IPs in restricted and
// allowlist modes; requiring an explicit, non-DNS port scope for a LAN host in
// allowlist mode) are enforced later, when the entries are applied.
func ValidateNetworkHosts(hosts []HostEntry) error {
	for i, h := range hosts {
		if ip := net.ParseIP(h.IP); ip == nil || ip.To4() == nil {
			return fmt.Errorf("network.hosts[%d]: %q is not a valid IPv4 address", i, h.IP)
		}
		if len(h.Hostnames) == 0 {
			return fmt.Errorf("network.hosts[%d] (%s): at least one hostname is required", i, h.IP)
		}
		for _, name := range h.Hostnames {
			if !hostnameRe.MatchString(name) {
				return fmt.Errorf("network.hosts[%d] (%s): %q is not a valid hostname", i, h.IP, name)
			}
		}
		for _, p := range h.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("network.hosts[%d] (%s): port %d is out of range (1-65535)", i, h.IP, p)
			}
		}
	}
	return nil
}

// ShellConfig contains shell session configuration
type ShellConfig struct {
	Tmux TmuxConfig `toml:"tmux"`
}

// TmuxConfig is [shell.tmux]: how coi runs the tool's tmux session.
type TmuxConfig struct {
	// Enabled runs the tool inside a tmux session (default: true).
	Enabled *bool `toml:"enabled"`
	// RightClickMenu keeps tmux's right-click menu (split, swap, kill,
	// zoom...) in the tool's tmux session (default: false). Off, coi unbinds
	// it: a right-click goes to a program that tracks the mouse and otherwise
	// does nothing. Mouse mode stays on either way, so the wheel scrolls.
	RightClickMenu *bool `toml:"right_click_menu"`
}

// TmuxEnabled reports the effective [shell.tmux] enabled: true unless it is
// set to false.
func (s ShellConfig) TmuxEnabled() bool {
	return s.Tmux.Enabled == nil || *s.Tmux.Enabled
}

// TmuxRightClickMenuEnabled reports the effective [shell.tmux]
// right_click_menu: false unless it is set to true.
func (s ShellConfig) TmuxRightClickMenuEnabled() bool {
	return s.Tmux.RightClickMenu != nil && *s.Tmux.RightClickMenu
}

// DetectionConfig holds source URLs and local directories for
// threat-detection databases. The directories are honored from trusted
// config only: a project config must not point the monitor at rule
// databases of its choice (see sanitizeUntrustedMonitoring).
type DetectionConfig struct {
	GTFOBinsSource string `toml:"gtfobins_source"` // Git URL for GTFOBins repo
	GTFOBinsDir    string `toml:"gtfobins_dir"`    // Local clone directory (~/.coi/gtfobins)
	SigmaSource    string `toml:"sigma_source"`    // Git URL for SigmaHQ/sigma repo
	SigmaDir       string `toml:"sigma_dir"`       // Local clone directory (~/.coi/sigma)
}

// Config represents the complete configuration
type Config struct {
	Container   ContainerConfig   `toml:"container"`
	Defaults    DefaultsConfig    `toml:"defaults"`
	Paths       PathsConfig       `toml:"paths"`
	Incus       IncusConfig       `toml:"incus"`
	Network     NetworkConfig     `toml:"network"`
	Tool        ToolConfig        `toml:"tool"`
	Shell       ShellConfig       `toml:"shell"`
	Mounts      MountsConfig      `toml:"mounts"`
	Sockets     []SocketEntry     `toml:"sockets"`
	Ports       PortsConfig       `toml:"ports"`
	Credentials []CredentialEntry `toml:"credentials"`
	Limits      LimitsConfig      `toml:"limits"`
	Git         GitConfig         `toml:"git"`
	SSH         SSHConfig         `toml:"ssh"`
	Security    SecurityConfig    `toml:"security"`
	Monitoring  MonitoringConfig  `toml:"monitoring"`
	Timezone    TimezoneConfig    `toml:"timezone"`
	Clean       CleanConfig       `toml:"clean"`
	Exec        ExecConfig        `toml:"exec"`
	Detection   DetectionConfig   `toml:"detection"`
	// Prompts is the named "fire and forget" prompt registry consumed by
	// `coi run --prompt-name <name>` (#701). Each value is either an inline
	// string or a { file = "..." } table; see PromptEntry.
	Prompts            map[string]PromptEntry   `toml:"prompts"`
	Profiles           map[string]ProfileConfig `toml:"-"` // Populated by loadProfileDirectories, not from TOML
	ProfileContextFile string                   `toml:"-"` // Set by ApplyProfile, read by session setup

	pendingProfiles map[string]pendingProfile // Listed by LoadOnDemand, not read yet

	// preProfileBuild is the [container.build] of the top-level config files
	// plus any project overlay, captured before the first ApplyProfile merged
	// a profile in; project overlays merged later update it too. Read through
	// PreProfileBuild.
	preProfileBuild *BuildConfig

	// addsToolAPIDomains is set once a profile that adds the tool's
	// api_domains is applied; addedAPIDomains are the hosts it added for the
	// current tool.
	addsToolAPIDomains bool
	addedAPIDomains    []string

	// untrustedRefusals are the settings refused from untrusted config while
	// loading (UntrustedRefusals).
	untrustedRefusals []UntrustedRefusal
}

// PromptEntry is one entry in the [prompts] registry. It is a union that
// accepts either a bare TOML string (inline prompt text) or a table with a
// single `file` key pointing at a Markdown/text file whose contents are the
// prompt:
//
//	[prompts]
//	quick   = "Summarize the open issues."
//	triage  = { file = "prompts/triage.md" }
//
// Exactly one of Text/File is set. A `file` path is resolved relative to the
// config file's directory at load time (like [container.build] script) and is
// honored only from trusted-scope config — an untrusted project config's
// file= entry is stripped at load, since it would read an arbitrary host file
// into an agent the container controls (same risk class as [tool] context_file).
type PromptEntry struct {
	Text string `toml:"-"`    // inline string form
	File string `toml:"file"` // table form; resolved to an absolute host path at load
}

// UnmarshalTOML implements toml.Unmarshaler so a [prompts] value can be either
// a bare string or a { file = "..." } table. Any other shape is a hard error
// so a malformed entry fails loudly at load instead of resolving to empty.
func (p *PromptEntry) UnmarshalTOML(v interface{}) error {
	switch t := v.(type) {
	case string:
		p.Text = t
		return nil
	case map[string]interface{}:
		raw, ok := t["file"]
		if !ok {
			return fmt.Errorf("prompt table entry must have a string 'file' key")
		}
		file, ok := raw.(string)
		if !ok {
			return fmt.Errorf("prompt table entry 'file' must be a string")
		}
		// Reject unknown keys so a typo (e.g. `fille`) fails loudly instead of
		// being silently ignored — matches the profile JSON schema, which sets
		// additionalProperties:false on a PromptEntry table.
		for k := range t {
			if k != "file" {
				return fmt.Errorf("prompt table entry has unknown key %q (only 'file' is allowed)", k)
			}
		}
		p.File = file
		return nil
	default:
		return fmt.Errorf("prompt entry must be a string or a { file = \"...\" } table")
	}
}

// BuildConfig defines how to build the project's custom image
type BuildConfig struct {
	Base        string   `toml:"base"`        // Base image (default: "coi")
	Script      string   `toml:"script"`      // Path to build script (relative to config file or absolute)
	Commands    []string `toml:"commands"`    // Inline build commands (alternative to script)
	Compression string   `toml:"compression"` // Image compression algorithm (e.g. "none", "gzip", "xz"; empty = Incus default)
	// Agents selects which AI agents the base image installs (e.g. ["claude"]).
	// Empty/unset installs the default agent set (opt-in agents like codex are
	// excluded — request them explicitly, #698). Names are validated against
	// the tool registry at build time. Issue #454.
	Agents []string `toml:"agents"`
	// CloudInit keeps cloud-init enabled in the built coi image. Off by default:
	// coi containers don't need it (Incus sets the hostname, the image ships
	// its own DHCP config), and it runs on every boot ahead of the network,
	// delaying each container start. Set true (and rebuild) to keep it.
	CloudInit *bool `toml:"cloud_init"`
	// ScriptSource and CommandsSource name the config file that set Script and
	// Commands, recorded by the loader where it resolves the paths. Not config
	// keys; they let the auto-build prompt say where the build steps come from.
	ScriptSource   string `toml:"-" json:"-"`
	CommandsSource string `toml:"-" json:"-"`
}

// StepsSource returns the config file that set the build steps: the script's
// file when Script is set (the script wins over commands), else the
// commands' file. Empty when neither is set or the source is unknown.
func (b *BuildConfig) StepsSource() string {
	if b.Script != "" {
		return b.ScriptSource
	}
	if len(b.Commands) > 0 {
		return b.CommandsSource
	}
	return ""
}

// IsCloudInitEnabled reports whether the coi image should keep cloud-init
// enabled (default false).
func (b *BuildConfig) IsCloudInitEnabled() bool {
	return b.CloudInit != nil && *b.CloudInit
}

// HasBuildConfig returns true if a build configuration is defined (script or commands)
func (b *BuildConfig) HasBuildConfig() bool {
	return b.Script != "" || len(b.Commands) > 0
}

// ContainerConfig consolidates container-shape settings introduced in 0.8.0:
// image, persistence, storage pool, and build configuration.
// Replaces the legacy split of [defaults] image, [defaults] persistent,
// and top-level [build]. The same struct is embedded in both Config and
// ProfileConfig so global and profile configs are symmetric.
type ContainerConfig struct {
	Image           string      `toml:"image"`
	Persistent      *bool       `toml:"persistent"`
	ShutdownTimeout int         `toml:"shutdown_timeout"` // Seconds to wait for graceful shutdown before force-killing (default: 60)
	ReadyTimeout    int         `toml:"ready_timeout"`    // Seconds to wait for a launched container to become ready (default: 30)
	StoragePool     string      `toml:"storage_pool"`
	Alias           string      `toml:"alias"`
	Build           BuildConfig `toml:"build"`
	StaleBaseCheck  string      `toml:"stale_base_check"` // "error", "warn", "off"

	// SessionName decouples the session identity from the workspace path.
	// When set, container names, slot allocation, port allocation, and the
	// saved-session store are all keyed on this name instead of a hash of the
	// workspace's absolute path — so the same persistent session continues
	// (--resume/--continue) even when the workspace is mounted at a different
	// location. Intended for profiles: point different checkouts of a project
	// at one named session. Honored from TRUSTED scope only (~/.coi or
	// COI_CONFIG, and profiles under them): session identity selects which
	// persistent container and saved session state (conversation history,
	// restored credentials) a launch attaches to, so a cloned repo must not
	// be able to attach itself to another project's session.
	SessionName string `toml:"session_name"`

	// Docker controls whether the container is configured for Docker/nested
	// containers (security.nesting, mknod/setxattr syscall interception, and
	// the unprivileged low-port sysctl). Defaults to true so Docker works out
	// of the box. Set false to shrink the shared-kernel attack surface when
	// Docker-in-container is not needed. Re-enabling from an untrusted repo
	// config is stripped (a cloned repo must not widen the kernel surface a
	// trusted profile narrowed); an untrusted `docker = false` is honored
	// because it only tightens.
	Docker *bool `toml:"docker"`

	// KeepOnFailedSave keeps a stopped non-persistent container whose session
	// save failed (e.g. host disk full) instead of deleting it, so the
	// conversation since the last saved copy can still be saved with
	// `coi shell --resume=<session id>` (the id coi prints). Off by default:
	// kept containers use disk and memory until removed.
	KeepOnFailedSave *bool `toml:"keep_on_failed_save"`

	// DeleteProtection marks launched containers delete-protected: coi sets
	// Incus' security.protection.delete and its own user.coi.delete_protection
	// key, so `coi kill`, `coi shutdown`, `coi clean` and `incus delete` never
	// delete them without an explicit `coi container unprotect`. Implies
	// persistent when [container] persistent is unset; an explicit
	// persistent = false with it is a config error (Incus deletes an ephemeral
	// container on stop even when protected).
	DeleteProtection *bool `toml:"delete_protection"`
}

// IsDeleteProtectionEnabled reports whether launched containers are protected
// from deletion (default false).
func (c *ContainerConfig) IsDeleteProtectionEnabled() bool {
	return c.DeleteProtection != nil && *c.DeleteProtection
}

// IsPersistentEnabled reports whether launches are persistent: the explicit
// [container] persistent value, or true when delete_protection is enabled and
// persistent is unset — a delete-protected container must not be ephemeral,
// which Incus deletes on stop regardless of protection.
func (c *ContainerConfig) IsPersistentEnabled() bool {
	if c.Persistent != nil {
		return *c.Persistent
	}
	return c.IsDeleteProtectionEnabled()
}

// IsDockerEnabled reports whether Docker/nested-container support should be
// configured. Defaults to true when unset, matching pre-flag behavior.
func (c *ContainerConfig) IsDockerEnabled() bool {
	if c == nil || c.Docker == nil {
		return true
	}
	return *c.Docker
}

// HasContainerConfig reports whether any field is set.
func (c *ContainerConfig) HasContainerConfig() bool {
	return c.Image != "" ||
		c.Persistent != nil ||
		c.ShutdownTimeout != 0 ||
		c.ReadyTimeout != 0 ||
		c.StoragePool != "" ||
		c.Alias != "" ||
		c.StaleBaseCheck != "" ||
		c.SessionName != "" ||
		c.Docker != nil ||
		c.KeepOnFailedSave != nil ||
		c.DeleteProtection != nil ||
		c.Build.HasBuildConfig()
}

// IsKeepOnFailedSaveEnabled reports whether [container] keep_on_failed_save
// is on. Defaults to false when unset.
func (c *ContainerConfig) IsKeepOnFailedSaveEnabled() bool {
	return c != nil && c.KeepOnFailedSave != nil && *c.KeepOnFailedSave
}

// ShutdownTimeoutSeconds returns the graceful-shutdown window in seconds,
// defaulting to DefaultShutdownTimeoutSeconds when unset.
func (c *ContainerConfig) ShutdownTimeoutSeconds() int {
	if c.ShutdownTimeout <= 0 {
		return DefaultShutdownTimeoutSeconds
	}
	return c.ShutdownTimeout
}

// ReadyTimeoutSeconds returns the container-readiness window in seconds,
// defaulting to 30 when unset. Like the shutdown window, how long to wait
// for a boot is policy, not a per-invocation whim — slow hosts (nested
// virtualization, cold storage pools, loaded CI runners) occasionally need
// more than the default.
func (c *ContainerConfig) ReadyTimeoutSeconds() int {
	if c.ReadyTimeout <= 0 {
		return 30
	}
	return c.ReadyTimeout
}

// TimezoneConfig contains timezone settings for containers
type TimezoneConfig struct {
	Mode string `toml:"mode"` // "host" (default), "fixed", "utc"
	Name string `toml:"name"` // IANA timezone name, only used when mode = "fixed"
}

// CleanConfig contains `coi clean` settings
type CleanConfig struct {
	// StoppedOlderThan makes `coi clean` delete only stopped containers whose
	// Incus last_used_at (the last start, not the stop) is older than this:
	// "7d", "36h". Unset = every stopped container. Persistent containers
	// are kept either way unless --include-persistent.
	StoppedOlderThan string `toml:"stopped_older_than"`
}

// ExecConfig contains `coi container exec` settings
type ExecConfig struct {
	// Timeout bounds one `coi container exec` command: a Go duration, "30s",
	// "5m". On expiry coi stops the command and exits 124, as timeout(1).
	// Unset = no time limit.
	Timeout string `toml:"timeout"`
	// MaxOutput caps the bytes `coi container exec --capture` keeps per
	// stream, keeping the head and the tail of what the command wrote.
	// Unset or 0 = keep everything; a pointer so an explicit 0 lifts an
	// earlier limit.
	MaxOutput *int `toml:"max_output"`
}

// SSHConfig contains SSH-related settings
type SSHConfig struct {
	ForwardAgent *bool `toml:"forward_agent"` // Forward host SSH agent to container (default: false)
}

// GitConfig contains git-related security settings
type GitConfig struct {
	WritableHooks *bool `toml:"writable_hooks"` // Allow container to write to .git/hooks (default: false)
	// Name and Email pin an explicit commit identity into the container's global
	// git config, taking precedence over the host's global git config. They are
	// honored only from trusted-scope config (~/.coi/config.toml / $COI_CONFIG);
	// an untrusted project config choosing the author identity is stripped by
	// sanitizeUntrustedGit (a cloned repo must not pick who its commits appear to
	// be authored by).
	Name  string `toml:"name"`
	Email string `toml:"email"`
	// SeedHostIdentity controls whether Coi reads the host's global
	// `git config --global user.name/user.email` and installs it in the container
	// when no explicit Name/Email is given. Defaults to true. Set false to keep
	// the fail-closed guard only (git refuses commits until the tool sets an
	// identity), e.g. to avoid copying the host identity into the container.
	SeedHostIdentity *bool `toml:"seed_host_identity"`
	// Readonly, when true, LOCKS the configured identity so an agent cannot commit
	// as anyone else. Three layers, because a config file alone loses to `-c`,
	// `--author`, and env:
	//   1. mounts ~/.gitconfig read-only (the WHOLE global gitconfig — ANY
	//      `git config --global …`, incl. aliases/editor/credential.helper, fails;
	//      use per-repo `--local` for those);
	//   2. pins GIT_AUTHOR_*/GIT_COMMITTER_* as container-level env, which beats
	//      `git -c user.*` (the config `-c` override no longer wins);
	//   3. installs a root-owned post-commit re-stamp hook that rewrites any commit
	//      whose author/committer isn't the locked identity — catching
	//      `git commit --author=…` and an agent that exports its own GIT_*.
	// Only takes effect with a resolvable identity (name/email or a seeded host
	// identity); fails closed if it cannot be applied. Trusted-scope only, like
	// name/email. Default false (writable, as before).
	//
	// Residual gaps (documented, accepted): a repo whose LOCAL git config sets
	// core.hooksPath (husky) evades the re-stamp hook; and an adversarial agent
	// that exports GIT_CONFIG_GLOBAL bypasses the mounted gitconfig (dropping
	// useConfigOnly + the baked core.hooksPath), so `--author` sticks — the env
	// layer still forces the committer. No tool exposes an author-identity
	// managed-setting analog to includeCoAuthoredBy, so these can't be closed at
	// the tool source.
	Readonly *bool `toml:"readonly"`
	// StripAttribution installs a global commit-msg hook (core.hooksPath →
	// /etc/coi/git-hooks, root-owned) that strips auto-injected AI attribution
	// from every commit message — `Co-Authored-By: <tool bot>` trailers and
	// "Generated with …" footers — so commits carry only the configured author
	// identity (#788). Strip-don't-reject: it never blocks a commit. For Claude
	// it additionally enforces empty commit/PR attribution via managed settings.
	// Default TRUE (clean history out of the box); set false to keep tool
	// attribution. Trusted-scope only, like name/email — a cloned repo must not
	// control how commits made in it are attributed.
	//
	// Known limitation: a repo whose LOCAL git config sets core.hooksPath (e.g.
	// husky writes `core.hooksPath = .husky` into .git/config) overrides the
	// global hook, so the strip does not run there; and `git commit --no-verify`
	// skips commit-msg hooks entirely. The Claude managed-settings layer still
	// covers both cases for Claude Code.
	StripAttribution *bool `toml:"strip_attribution"`
	// StripAttributionPatterns replaces the default strip patterns (grep -E
	// extended regexes, matched per message line) when non-empty. Trusted-scope
	// only, together with StripAttribution.
	StripAttributionPatterns []string `toml:"strip_attribution_patterns"`
	// ProtectedBranches installs root-owned pre-commit/pre-push hooks that refuse
	// committing on, and pushing to, any listed branch — so an autonomous agent
	// works on feature branches, never main. A POINTER so the config can express
	// three states that a plain slice cannot: nil (field absent) → the default
	// []{"main","master"}; a non-empty slice → that exact set; an explicit empty
	// slice (`protected_branches = []`) → the guard is disabled. Resolve via
	// EffectiveProtectedBranches, never by reading the field directly.
	//
	// Trusted-scope only: an untrusted project config cannot shrink or empty the
	// list (sanitizeUntrustedGit nils it, falling back to the default so the
	// guard stays on). Accepted limitations, same as the other git hooks:
	// `--no-verify` bypasses client hooks, and a repo-local core.hooksPath (husky)
	// overrides the global one — server-side branch protection is the real backstop.
	ProtectedBranches *[]string `toml:"protected_branches"`
}

// defaultProtectedBranches is the branch set guarded when [git]
// protected_branches is not configured. Kept here (not in the embedded TOML) so
// the nil-vs-empty tri-state survives: a live TOML default could not be
// distinguished from an explicit `protected_branches = []` that disables it.
var defaultProtectedBranches = []string{"main", "master"}

// IsSeedHostIdentityEnabled reports whether host-global git identity seeding is
// enabled. Defaults to true when the field is not explicitly set (nil receiver
// or nil field), matching the pre-flag behavior.
func (g *GitConfig) IsSeedHostIdentityEnabled() bool {
	if g == nil || g.SeedHostIdentity == nil {
		return true
	}
	return *g.SeedHostIdentity
}

// IsReadonlyEnabled reports whether the configured git identity should be locked
// read-only in the container. Default false (nil receiver or field).
func (g *GitConfig) IsReadonlyEnabled() bool {
	return g != nil && g.Readonly != nil && *g.Readonly
}

// IsStripAttributionEnabled reports whether the AI-attribution strip hook is
// enabled. Defaults to TRUE when unset (nil receiver or field): clean commit
// history is the out-of-the-box behavior, per #788.
func (g *GitConfig) IsStripAttributionEnabled() bool {
	if g == nil || g.StripAttribution == nil {
		return true
	}
	return *g.StripAttribution
}

// EffectiveProtectedBranches resolves the branch guard set. A nil field (config
// absent) yields the default []{"main","master"}; a configured slice — including
// an explicit empty one that disables the guard — is returned verbatim. The
// returned slice is a copy, so callers can retain it safely.
func (g *GitConfig) EffectiveProtectedBranches() []string {
	if g == nil || g.ProtectedBranches == nil {
		return append([]string(nil), defaultProtectedBranches...)
	}
	return append([]string(nil), (*g.ProtectedBranches)...)
}

// SecurityConfig contains security-related settings for workspace protection
type SecurityConfig struct {
	// ProtectedPaths is a list of paths (relative to workspace) to mount
	// read-only. These paths are protected to prevent containers from modifying
	// files that could execute automatically on the host (e.g., git hooks, IDE
	// configs, agent tool settings). Defaults: see [security] protected_paths in
	// internal/config/embedded/default_config.toml.
	ProtectedPaths []string `toml:"protected_paths"`
	// AdditionalProtectedPaths allows adding more paths without replacing defaults
	AdditionalProtectedPaths []string `toml:"additional_protected_paths"`
	// DisableProtection completely disables read-only mounting of protected paths
	DisableProtection bool `toml:"disable_protection"`
	// HostImmutable applies the Linux immutable attribute (chattr +i) on protected
	// paths on the host before starting the container. This prevents the unshare+umount
	// bypass of read-only bind mounts. Requires CAP_LINUX_IMMUTABLE on the coi binary.
	// Default: true. Set to false to disable.
	HostImmutable *bool `toml:"host_immutable"`
	// WritablePaths removes specific entries from the effective protected paths,
	// re-allowing the container to write them (e.g. [".claude/settings.json"] to
	// let the agent manage its own project settings). It is the generic opt-out
	// for any protected path. Only honored from trusted-scope config
	// (~/.coi/config.toml or $COI_CONFIG) — an untrusted project config cannot
	// remove protections (see sanitizeUntrustedSecurity), so a cloned repo cannot
	// turn off read-only protection of host-auto-executing files.
	WritablePaths []string `toml:"writable_paths"`
	// SecretPaths is a list of workspace-relative globs to MASK inside the
	// container: each match is mounted read-only over an empty file/dir so the
	// contained agent can neither read its contents nor modify it (e.g.
	// [".env", "*.pem", "secrets/**"]). The host file is left untouched. Unlike
	// protected_paths (read-only, but contents stay readable), this hides
	// contents — repo-local secret read-exfil + tamper protection. A file the
	// host replaces while the container runs is masked again, and may be
	// readable until then; if that fails the container is frozen. Purely
	// additive, so it is honored from any scope and merges as a union: an
	// untrusted project config can only ADD denies, never remove them.
	SecretPaths []string `toml:"secret_paths"`
	// ReduceKernelSurface opts into kernel attack-surface hardening: it
	// disables Docker/nested-container support (overriding [container] docker)
	// and denies the syscall families behind most recent kernel escape chains
	// (io_uring, bpf, userfaultfd, keyring) via security.syscalls.deny. The
	// container still shares the host kernel — this narrows the boundary, it
	// does not make it safe against a kernel 0-day. Default: false. Trusted
	// scope only: stripped from untrusted repo configs in either direction,
	// because its syscall deny list can break legitimate non-Docker workloads
	// in the container — a broader blast radius than [container] docker = false
	// (which only turns off nesting and IS honored from untrusted scope).
	ReduceKernelSurface *bool `toml:"reduce_kernel_surface"`
	// ReduceKernelSurfaceStrict is the opt-in STRICT tier on top of
	// reduce_kernel_surface: it additionally denies perf_event_open (a
	// long-standing kernel-LPE vector). It is separate from the base list
	// because, unlike io_uring/bpf/userfaultfd/keyring — which have transparent
	// in-container fallbacks (e.g. libuv drops to its thread pool) — denying
	// perf_event_open removes real capability: kernel-level profiling (perf,
	// JVM async-profiler's perf mode) stops working, though it degrades
	// gracefully (EPERM, no crash). Enabling it implies reduce_kernel_surface.
	// Same default (false) and same trusted-scope-only handling as the base
	// flag: stripped from untrusted repo configs in both directions.
	ReduceKernelSurfaceStrict *bool `toml:"reduce_kernel_surface_strict"`
	// PasswordlessSudo keeps the image's NOPASSWD sudo rule for the code user.
	// Set to false to run the session without any sudo: the rule is disabled
	// and the code user leaves the sudo group at session start, so the agent
	// cannot become root or install system packages. It also turns Docker off
	// (overriding [container] docker): the docker socket would give root back.
	// Packages the agent needs then come from the image ([container.build]
	// script or commands). The session fails to start when it would run as
	// root (an image without the code user). Default: true (the
	// built-in hardened profile sets false). Trusted scope only: stripped from
	// untrusted repo configs in both directions.
	PasswordlessSudo *bool `toml:"passwordless_sudo"`
	// AllowCoiDirMounts allows a [[mounts]] entry or a `coi container mount`
	// source that contains coi's own directory (~/.coi) or lies in it, and one
	// that passes through a directory coi cannot read (it cannot be checked
	// against ~/.coi). Such a mount hands the container coi's config, sessions
	// and logs, and a writable one lets the agent rewrite trusted config that
	// the next session applies. Default: false (refused). Trusted scope only:
	// stripped from untrusted repo configs in both directions.
	AllowCoiDirMounts *bool `toml:"allow_coi_dir_mounts"`
}

// IsPasswordlessSudoEnabled reports whether the code user keeps passwordless
// sudo. Default true (nil receiver or field).
func (s *SecurityConfig) IsPasswordlessSudoEnabled() bool {
	return s == nil || s.PasswordlessSudo == nil || *s.PasswordlessSudo
}

// IsAllowCoiDirMountsEnabled reports whether a mount source may contain coi's
// own directory or lie in it. Default false (nil receiver or field).
func (s *SecurityConfig) IsAllowCoiDirMountsEnabled() bool {
	return s != nil && s.AllowCoiDirMounts != nil && *s.AllowCoiDirMounts
}

// IsReduceKernelSurfaceEnabled reports whether kernel attack-surface hardening
// is enabled. The strict tier implies the base tier, so this is true whenever
// either flag is set. Default false (nil receiver or fields).
func (s *SecurityConfig) IsReduceKernelSurfaceEnabled() bool {
	if s == nil {
		return false
	}
	if s.ReduceKernelSurface != nil && *s.ReduceKernelSurface {
		return true
	}
	return s.IsReduceKernelSurfaceStrictEnabled()
}

// IsReduceKernelSurfaceStrictEnabled reports whether the opt-in strict tier
// (additionally deny perf_event_open) is enabled. Default false.
func (s *SecurityConfig) IsReduceKernelSurfaceStrictEnabled() bool {
	return s != nil && s.ReduceKernelSurfaceStrict != nil && *s.ReduceKernelSurfaceStrict
}

// IsReduceKernelSurfaceBaseEnabled reports whether the BASE flag itself is set,
// independent of the strict tier's implication. Use this only to distinguish
// which flag the user actually wrote (e.g. for messaging); for "is hardening
// active" use IsReduceKernelSurfaceEnabled.
func (s *SecurityConfig) IsReduceKernelSurfaceBaseEnabled() bool {
	return s != nil && s.ReduceKernelSurface != nil && *s.ReduceKernelSurface
}

// pathMatchKey normalizes a workspace-relative config path for matching:
// slash-normalized and cleaned, the form protected paths take at mount time,
// so entries written with a trailing slash or a ./ prefix name the same path.
func pathMatchKey(p string) string {
	return filepath.ToSlash(filepath.Clean(p))
}

// GetEffectiveProtectedPaths returns the combined list of protected paths
// (protected_paths + additional_protected_paths) minus any writable_paths
// opt-outs. Entries on both sides are matched as cleaned, slash-normalized
// paths, so a trailing slash or a ./ prefix never changes the match.
func (s *SecurityConfig) GetEffectiveProtectedPaths() []string {
	if s.DisableProtection {
		return nil
	}
	writable := make(map[string]bool, len(s.WritablePaths))
	for _, w := range s.WritablePaths {
		writable[pathMatchKey(w)] = true
	}
	paths := make([]string, 0, len(s.ProtectedPaths)+len(s.AdditionalProtectedPaths))
	for _, p := range append(append([]string{}, s.ProtectedPaths...), s.AdditionalProtectedPaths...) {
		if writable[pathMatchKey(p)] {
			continue
		}
		paths = append(paths, p)
	}
	return paths
}

// IsWritablePath reports whether relPath was explicitly opted out of protection
// via [security] writable_paths (a trusted-scope-only list). Entries are
// matched as cleaned, slash-normalized paths, so an entry written with either
// slash style, a trailing slash or a ./ prefix still matches. Callers
// that discover protected paths dynamically (e.g. per-worktree git configs that
// GetEffectiveProtectedPaths cannot enumerate) use this to honor the same opt-out.
func (s *SecurityConfig) IsWritablePath(relPath string) bool {
	target := pathMatchKey(relPath)
	for _, w := range s.WritablePaths {
		if pathMatchKey(w) == target {
			return true
		}
	}
	return false
}

// IsHostImmutableEnabled returns whether host-side immutable protection is enabled.
// Defaults to true when the field is not explicitly set.
func (s *SecurityConfig) IsHostImmutableEnabled() bool {
	if s.HostImmutable == nil {
		return true
	}
	return *s.HostImmutable
}

// DefaultsConfig contains default settings
type DefaultsConfig struct {
	// Profile names the profile to apply when `--profile` is not passed, so a
	// user's opinionated setup applies without retyping it (#607). `coi` gives
	// this profile; `coi --profile default` still gives the synthesized clone of
	// global config. Honored ONLY from trusted-scope config (an untrusted
	// project config redirecting the no-flag default could downgrade the user's
	// chosen environment) — stripped from project config at load time. A name
	// that does not resolve to a known profile is a hard error at startup.
	Profile string `toml:"profile"`
	// ForwardEnv, Environment and EnvCommands name container env variables. A
	// name must be a shell name (letters, digits and _, not starting with a
	// digit): coi applies the env with a shell script, so commands given an
	// env with another name fail.
	ForwardEnv  []string          `toml:"forward_env"`
	Environment map[string]string `toml:"environment"`
	// EnvCommands maps env var names to host commands run at session start; the
	// trimmed stdout becomes the value. Honored ONLY from trusted-scope config
	// (running a host command is host code execution) — stripped from untrusted
	// project config/profiles at load time. The minted value is present in the
	// container env for the session.
	EnvCommands map[string]string `toml:"env_commands"`
	// EnvCommandTimeout bounds each env_commands invocation (duration string,
	// e.g. "30s"). Empty defaults to 30s.
	EnvCommandTimeout string `toml:"env_command_timeout"`
}

// PathsConfig contains path settings
type PathsConfig struct {
	SessionsDir           string `toml:"sessions_dir"`
	StorageDir            string `toml:"storage_dir"`
	LogsDir               string `toml:"logs_dir"`
	PreserveWorkspacePath bool   `toml:"preserve_workspace_path"` // Mount workspace at same path as host (e.g., /home/user/project instead of /workspace)
}

// IncusConfig contains Incus-specific settings. The whole section is honored
// ONLY from trusted-scope config (which Incus project holds the containers and
// which uid/user the code user maps to are host and identity choices) —
// stripped from untrusted project config/profiles at load time.
type IncusConfig struct {
	Project      string `toml:"project"`
	Group        string `toml:"group"`
	CodeUID      int    `toml:"code_uid"`
	CodeUser     string `toml:"code_user"`
	DisableShift bool   `toml:"disable_shift"` // Force UID shifting off; use raw.idmap instead. Rarely needed now: coi statfs's the workspace source and skips shift on its own for FUSE-family filesystems, which covers the OrbStack/Colima/Lima host shares this used to be set by hand for (#683). Keep it for a source coi's check clears but that still can't do idmapped mounts — the symptom is a start failure with "idmapping abilities are required but aren't supported on system" (#678), or a workspace that mounts but is unwritable.
}

// NetworkMode represents the network isolation mode
type NetworkMode string

// PendingDomains is the allowed_domains list of one untrusted source file,
// not yet approved with `coi trust`.
type PendingDomains struct {
	Source  string   // absolute path of the config or profile file
	Domains []string // as the file declares them
}

// ApplyModeNone makes a none-mode config an allowlist that opens nothing: an
// empty allowed_domains, no pending (project) domains, no [[network.hosts]],
// no allowed_ports or dns_servers, and no LAN or host access. Outside none
// mode it does nothing. It is idempotent; GateAllowedDomains and the network
// manager both call it, so no destination reaches the firewall in none mode
// whatever the merged config holds.
func (n *NetworkConfig) ApplyModeNone() {
	if n == nil || n.Mode != NetworkModeNone {
		return
	}
	n.AllowedDomains = []string{}
	n.PendingDomains = nil
	n.Hosts = nil
	n.AllowedPorts = nil
	n.DNSServers = nil
	off := false
	n.AllowLocalNetworkAccess = &off
	n.AllowHostAccess = &off
}

// NetworkConfig contains network isolation settings
type NetworkConfig struct {
	// Mode is the network isolation mode. A mode from an untrusted (project)
	// source is ignored when it is weaker than the effective mode:
	// "restricted" over "allowlist" (open public egress), and "allowlist" or
	// "restricted" over "none". It applies when as strong or stronger. The
	// image build container runs under this mode too: "allowlist" and "none"
	// build in restricted mode with the private-network and metadata blocks on.
	Mode NetworkMode `toml:"mode"`
	// modeUntrusted marks Mode as set by an untrusted project profile, so it
	// is refused wherever the profile is merged (see refusesUntrustedMode).
	// It is copied together with Mode.
	modeUntrusted         bool
	BlockPrivateNetworks  *bool `toml:"block_private_networks"`
	BlockMetadataEndpoint *bool `toml:"block_metadata_endpoint"`
	// AllowedDomains is the allowlist-mode reachable-destination list: hostnames,
	// IPv4 addresses, and IPv4 CIDRs. Each entry may carry a per-destination port
	// scope as ":ports" — a comma list of single ports and/or lo-hi ranges, e.g.
	// "github.com:443", "203.0.113.10:8080", "198.51.100.0/24:22",
	// "svc:8000-8100". An entry with no port inherits the global allowed_ports
	// (else all ports), so a per-entry scope tightens just that destination.
	// Private (PrivateNetworkCIDRs, link-local) entries are rejected unless
	// allow_local_network_access (link-local: and not
	// block_metadata_endpoint), which opens the whole private LAN, so a
	// private entry's ports limit nothing; one LAN service is a
	// [[network.hosts]] entry with ports. Exception: an address of the coi host
	// itself is reachable on the entry's ports only (host input rules), else
	// allowed_ports, else not at all, unless allow_host_access. IPv4 only;
	// wildcards rejected. A list from an untrusted (project) source is never
	// put here by the loader or a merge: it would replace the user's allowlist
	// (or open a host port). It is held in PendingDomains, and a launch ADDS
	// it to this list only after `coi trust` approved it (see
	// sanitizeUntrustedNetwork). nil (not set) and an explicit empty list
	// differ: allowlist mode refuses nil, while [] is an allowlist that opens
	// no destination.
	AllowedDomains []string `toml:"allowed_domains"`
	// PendingDomains are the allowed_domains lists untrusted sources declared,
	// one per source file, waiting for approval. Programmatic only.
	PendingDomains          []PendingDomains `toml:"-" json:"-"`
	RefreshIntervalMinutes  *int             `toml:"refresh_interval_minutes"`   // 0 = no refresh; a pointer so an explicit 0 overrides the default. Trusted-scope only
	AllowLocalNetworkAccess *bool            `toml:"allow_local_network_access"` // Allow established connections from entire local network (not just gateway)
	// AllowHostAccess lets a restricted or allowlist container reach every
	// service on the host itself (the bridge gateway and the host's other
	// addresses). Off by default: the host takes only DHCP, ping to the
	// gateway (rate-limited) and, in restricted mode, DNS from the container,
	// replies on connections the host opened, and the ports of
	// [[network.hosts]] and allowed_domains entries that name a host address.
	// Honored ONLY from trusted-scope config.
	AllowHostAccess *bool `toml:"allow_host_access"`
	// UseSudo controls whether Coi may invoke `sudo` for network operations (nft,
	// iptables). Defaults to true. When false, Coi never shells out to sudo: it
	// behaves as if passwordless sudo were unavailable, so `restricted`/`allowlist`
	// modes error out (no silent downgrade) and `open` mode runs without privileged
	// rules. For users who decline the installer's /etc/sudoers.d/coi-nft rule.
	// Honored ONLY from trusted-scope config: a project value would override
	// the user's choice either way.
	UseSudo *bool `toml:"use_sudo"`
	// Hosts are static name→address entries written into the container's
	// /etc/hosts, with firewall reachability applied to match the active mode
	// (#605). Honored ONLY from trusted-scope config — a name→IP mapping is a
	// spoofing primitive and reachability punches a firewall hole, so an
	// untrusted project config's entries are stripped at load time.
	Hosts []HostEntry `toml:"hosts"`
	// DNSServers pins the resolvers the container may reach on port 53. In
	// restricted mode Coi accepts :53 only to these addresses and rejects every
	// other off-box DNS query, so a compromised container cannot bypass your
	// resolver by talking straight to a public one (e.g. 8.8.8.8). The pin applies
	// to ALL destinations, including the LAN and even when allow_local_network_access
	// is set — so a LAN resolver (a Pi-hole) must be listed here by its exact IP to
	// stay reachable on :53. The bridge's own resolver (input path) is left
	// untouched, so normal resolution keeps working. IPv4 addresses only.
	// Incompatible with allowlist mode, which blocks all DNS and uses /etc/hosts.
	// Honored ONLY from trusted-scope config: a resolver pin from an untrusted
	// project config is a DNS-redirect primitive, so untrusted entries are stripped
	// at load time (see sanitizeUntrustedNetwork).
	DNSServers []string `toml:"dns_servers"`
	// AllowedPorts restricts outbound destination ports. When set, only these
	// TCP/UDP dports are allowed to permitted destinations (ICMP echo still
	// works); everything else is rejected. In restricted mode it caps the
	// otherwise-open internet egress. In allowlist mode it is the default port set
	// for allowed_domains entries (and [[network.hosts]] entries) that name no
	// port: an entry with its own ":ports" uses those instead, so
	// "api.anthropic.com:443" stays on 443 alone and is not widened or narrowed by
	// allowed_ports. The cap applies to LAN traffic too — even when
	// allow_local_network_access is set, the local network is reachable only on
	// these ports (so a compromised container cannot pivot to SSH/DBs on the LAN).
	// nil/empty keeps the default (all ports). Bridge-provided DNS is unaffected,
	// so include 53 here if the container resolves via an off-box resolver. Honored
	// ONLY from trusted-scope config.
	AllowedPorts []int `toml:"allowed_ports"`
}

// HostEntry maps one IPv4 address to one or more hostnames for the container's
// /etc/hosts. It is the config form of `[[network.hosts]]`.
//
// Ports optionally scopes the firewall reachability of this host to specific
// TCP/UDP destination ports (e.g. [443]) — the same per-destination cap Phase 3
// gives allowed_domains, so you can open a single LAN service (git:443)
// without widening the rest of egress. Empty inherits the global allowed_ports
// (else all ports). Applied in restricted and allowlist mode; ignored in open
// mode, which blocks nothing. A private host in allowlist mode requires a port
// scope (these ports, else allowed_ports) without 53 — see
// network.checkHostPortsEnforceable.
type HostEntry struct {
	IP        string   `toml:"ip"`
	Hostnames []string `toml:"hostnames"`
	Ports     []int    `toml:"ports"`
}

// ProfileConfig represents a named profile
type ProfileConfig struct {
	Inherits    string                 `toml:"inherits"` // Parent profile name for inheritance
	Container   ContainerConfig        `toml:"container"`
	Context     string                 `toml:"context"`      // Path to context .md file (resolved relative to profile dir)
	Environment map[string]string      `toml:"environment"`  // Shell names only, as in [defaults]
	EnvCommands map[string]string      `toml:"env_commands"` // Shell names only, as in [defaults]
	Prompts     map[string]PromptEntry `toml:"prompts"`      // Named prompt registry (#701); file= resolved relative to profile dir
	// EnvCommandTimeout mirrors [defaults] env_command_timeout so the timeout
	// governing this profile's env_commands can be set per profile (parity fix).
	// Trusted-scope only, like EnvCommands itself.
	EnvCommandTimeout string            `toml:"env_command_timeout"`
	Limits            *LimitsConfig     `toml:"limits"`
	Tool              *ToolConfig       `toml:"tool"`
	Mounts            MountList         `toml:"mounts"`
	Sockets           []SocketEntry     `toml:"sockets"`
	Ports             *PortsConfig      `toml:"ports"`
	Credentials       []CredentialEntry `toml:"credentials"`
	Network           *NetworkConfig    `toml:"network"`
	ForwardEnv        []string          `toml:"forward_env"` // Shell names only, as in [defaults]
	Source            string            `toml:"-"`           // Where this profile was loaded from (not serialized)
	// Trusted records whether the profile was loaded from a trusted scan root
	// (~/.coi or the COI_CONFIG dir), stamped by loadProfileDirectories at
	// load time — the authoritative signal for post-inheritance trust checks,
	// instead of lexically reconstructing the root from Source.
	Trusted bool `toml:"-"`
	// mountsFromConfig marks Mounts as a copy of the config's own mounts (the
	// synthesized "default" profile, or a profile inheriting them from it), so
	// ApplyProfile does not add them a second time.
	mountsFromConfig bool
	// networkFromConfig marks Network as a copy of the config's own network
	// (the synthesized "default" profile, or a profile inheriting it), so
	// ReapplyProfileNetwork does not undo a workspace overlay with it;
	// ownNetwork is the network the inheriting profiles set themselves, which
	// it re-merges.
	networkFromConfig bool
	ownNetwork        *NetworkConfig
	// addsToolAPIDomains makes ApplyProfile add the configured tool's
	// api_domains to allowed_domains (the built-in "hardened" profile and the
	// profiles inheriting it).
	addsToolAPIDomains bool
	// monitoringLayers are the [monitoring] and [limits.runtime] sections this
	// profile and the profiles it inherits contribute, parent first (see
	// monitoringLayer); unset: the profile's own sections alone.
	monitoringLayers []monitoringLayer

	// Extended fields — previously Config-only, now available in profiles
	Paths      *PathsConfig      `toml:"paths"`
	Incus      *IncusConfig      `toml:"incus"`
	Git        *GitConfig        `toml:"git"`
	SSH        *SSHConfig        `toml:"ssh"`
	Security   *SecurityConfig   `toml:"security"`
	Monitoring *MonitoringConfig `toml:"monitoring"`
	Timezone   *TimezoneConfig   `toml:"timezone"`
	Shell      *ShellConfig      `toml:"shell"`
	Clean      *CleanConfig      `toml:"clean"`
	Exec       *ExecConfig       `toml:"exec"`
}

// ToolConfig represents AI coding tool configuration
type ToolConfig struct {
	Name            string           `toml:"name"`              // Tool name: a built-in ("claude", "codex", ...) or one declared in ~/.coi/tools/<name>/tool.toml
	Binary          string           `toml:"binary"`            // Binary name to execute (if empty, uses tool name)
	PermissionMode  PermissionMode   `toml:"permission_mode"`   // Permission mode: "bypass" (default) or "interactive"
	ContextFile     string           `toml:"context_file"`      // Path to custom context .md file (supports ~ expansion; trusted scope only — reads a host file into the container)
	AutoContext     *bool            `toml:"auto_context"`      // Auto-inject sandbox context into tool's native system (default: true)
	ContextJSON     *bool            `toml:"context_json"`      // Write ~/SANDBOX_CONTEXT.json for programmatic consumers (default: true)
	ContextJSONFile string           `toml:"context_json_file"` // Path to custom context .json file (supports ~ expansion; overrides the generated JSON; trusted scope only)
	PreLaunch       []string         `toml:"pre_launch"`        // Shell commands run in the container before the tool starts in coi shell (e.g. "npm install"); trusted scope only
	Memory          ToolMemory       `toml:"memory"`            // Tool memory in a reused persistent container: "keep" (default) or "fresh"
	Skills          []string         `toml:"skills"`            // Host skill folders (each holding a SKILL.md; supports ~ expansion) copied into the tool's skills dir at launch; trusted scope only
	Claude          ClaudeToolConfig `toml:"claude"`            // Claude-specific settings
	Codex           CodexToolConfig  `toml:"codex"`             // Codex-specific settings
}

// ClaudeToolConfig contains Claude Code-specific settings
type ClaudeToolConfig struct {
	EffortLevel string `toml:"effort_level"` // Effort level: "low", "medium", "high", "xhigh", "max", "auto" (unset = user controls interactively)
	Model       string `toml:"model"`        // Claude model, delivered as ANTHROPIC_MODEL (e.g. "opus", "claude-opus-4-8"); unset = Claude Code's own default
}

// CodexToolConfig contains OpenAI Codex CLI-specific settings
type CodexToolConfig struct {
	Model           string `toml:"model"`            // Codex model, delivered as -m (e.g. "gpt-5-codex"); unset = codex's own default
	ReasoningEffort string `toml:"reasoning_effort"` // "minimal", "low", "medium", "high" — delivered as -c model_reasoning_effort=<v>; unset = codex's own default
}

// MountEntry represents a single directory mount configuration
type MountEntry struct {
	// Host path (supports ~ expansion). A source that contains coi's own
	// directory (~/.coi), lies in it, or passes through a directory coi cannot
	// read is refused unless [security] allow_coi_dir_mounts = true (see
	// CheckMountSource).
	Host      string `toml:"host"`
	Container string `toml:"container"` // Container path (must be absolute)
	Readonly  bool   `toml:"readonly"`  // Mount read-only (default: false)

	// Shift overrides the session-wide UID/GID shifting decision for THIS
	// mount, mapping directly to `incus config device add … shift=<v>` (#604).
	// nil (unset) inherits the session default the workspace uses — the common
	// case. shift=true forces an idmapped mount so host files show up owned by
	// the container's `code` user rather than nobody:nogroup; shift=false opts a
	// mount out. It is ignored (with a warning) on a container that uses
	// raw.idmap for UID mapping, since shift and raw.idmap are mutually
	// exclusive and raw.idmap already remaps the mount to `code`.
	Shift *bool `toml:"shift"`

	// Untrusted is set programmatically (never from TOML) when this mount was
	// loaded from an untrusted, project-scope config file. Such mounts that
	// resolve outside the workspace are gated behind explicit trust (`coi trust`)
	// to prevent a cloned repo from bind-mounting host paths writable (host RCE).
	Untrusted bool `toml:"-"`
	// SourcePath is the absolute path of the config file this mount came from.
	// Only populated for untrusted mounts; used to look up/record trust.
	SourcePath string `toml:"-"`
}

// MountsConfig contains mount-related configuration
type MountsConfig struct {
	Default []MountEntry `toml:"default"` // Default mounts for all sessions
	// rejectedKeys are keys inside [mounts] the decoder did not recognize.
	// BurntSushi marks a custom unmarshaler's whole subtree decoded, so they
	// never reach MetaData.Undecoded; the loader reports them with the other
	// unknown keys (rejectUnknownConfigKeys).
	rejectedKeys []string
}

// UnmarshalTOML lets top-level [mounts] accept EITHER the nested
// `default = [...]` / `[[mounts.default]]` form OR the flat `[[mounts]]` array
// form (the shape profiles historically used), so a mount block reads the same
// in a profile and in top-level config (#profile-config-symmetry).
func (mc *MountsConfig) UnmarshalTOML(v interface{}) error {
	entries, unknown, err := decodeMountEntries(v)
	if err != nil {
		return err
	}
	mc.Default = entries
	mc.rejectedKeys = unknown
	return nil
}

// MountList is the profile-scope `mounts` value. Its underlying type is
// []MountEntry (so every existing slice consumer keeps working unchanged), but
// its UnmarshalTOML accepts BOTH the flat `[[mounts]]` form and the nested
// `[[mounts.default]]` form — the same two shapes top-level [mounts] accepts —
// so mount blocks are symmetric across config scopes.
type MountList []MountEntry

// UnmarshalTOML accepts the flat or nested mount shape; see MountList.
// Unknown keys are left to the profile's schema validation, which lists
// every one with its entry path.
func (m *MountList) UnmarshalTOML(v interface{}) error {
	entries, _, err := decodeMountEntries(v)
	if err != nil {
		return err
	}
	*m = entries
	return nil
}

// decodeMountEntries decodes the raw TOML value of a `mounts` key into
// []MountEntry, accepting both shapes BurntSushi produces:
//   - flat `[[mounts]]`          -> []map[string]interface{}
//   - nested `[[mounts.default]]`-> map[string]interface{}{"default": [...]}
//
// Unknown keys are collected and returned, not an error: an error from a
// custom UnmarshalTOML aborts the whole decode and BurntSushi prefixes it
// with its own line info, so the loader's rejectUnknownConfigKeys reports
// the collected keys together with the unknown keys of every other section.
func decodeMountEntries(v interface{}) ([]MountEntry, []string, error) {
	if t, ok := v.(map[string]interface{}); ok { // nested { default = [...] }
		unknown := unknownMountKeys(t, "mounts", map[string]struct{}{"default": {}})
		raw, ok := t["default"]
		if !ok {
			// Without `default` every key of the table is unknown (a bare
			// [mounts] has none): name the typos, there is no shape left
			// to report.
			return nil, unknown, nil
		}
		maps, err := mountMapSlice(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("[mounts] default: %w", err)
		}
		entries, entryUnknown, err := mountEntriesFromMaps(maps, "mounts.default")
		if err != nil {
			return nil, nil, err
		}
		return entries, append(unknown, entryUnknown...), nil
	}
	// flat array form ([[mounts]])
	maps, err := mountMapSlice(v)
	if err != nil {
		return nil, nil, err
	}
	return mountEntriesFromMaps(maps, "mounts")
}

// mountEntryKeys are the keys a mount table accepts — the same set
// mountEntriesFromMaps decodes.
var mountEntryKeys = map[string]struct{}{
	"host":      {},
	"container": {},
	"readonly":  {},
	"shift":     {},
}

// unknownMountKeys names every key of t that is not in known, by its dotted
// config path, sorted for a stable error.
func unknownMountKeys(t map[string]interface{}, path string, known map[string]struct{}) []string {
	var unknown []string
	for k := range t {
		if _, ok := known[k]; !ok {
			unknown = append(unknown, path+"."+k)
		}
	}
	sort.Strings(unknown)
	return unknown
}

// mountMapSlice normalizes an array value into []map[string]interface{},
// tolerating the []interface{} shape an empty or mixed array can decode to.
func mountMapSlice(v interface{}) ([]map[string]interface{}, error) {
	switch t := v.(type) {
	case []map[string]interface{}:
		return t, nil
	case []interface{}:
		out := make([]map[string]interface{}, 0, len(t))
		for _, e := range t {
			m, ok := e.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("mount entry must be a { host, container } table")
			}
			out = append(out, m)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("mounts must be an array of { host, container } tables ([[mounts]]) or a { default = [...] } table")
	}
}

// mountEntriesFromMaps builds MountEntry values from decoded TOML tables,
// collecting keys outside mountEntryKeys (each named once) and validating the
// type of each recognized key. path names the mounts section for the
// collected unknown-key names.
func mountEntriesFromMaps(maps []map[string]interface{}, path string) ([]MountEntry, []string, error) {
	entries := make([]MountEntry, 0, len(maps))
	var unknown []string
	for _, m := range maps {
		for _, k := range unknownMountKeys(m, path, mountEntryKeys) {
			if !slices.Contains(unknown, k) {
				unknown = append(unknown, k)
			}
		}
		var e MountEntry
		if raw, ok := m["host"]; ok {
			s, ok := raw.(string)
			if !ok {
				return nil, nil, fmt.Errorf("mount `host` must be a string")
			}
			e.Host = s
		}
		if raw, ok := m["container"]; ok {
			s, ok := raw.(string)
			if !ok {
				return nil, nil, fmt.Errorf("mount `container` must be a string")
			}
			e.Container = s
		}
		if raw, ok := m["readonly"]; ok {
			b, ok := raw.(bool)
			if !ok {
				return nil, nil, fmt.Errorf("mount `readonly` must be a boolean")
			}
			e.Readonly = b
		}
		if raw, ok := m["shift"]; ok {
			b, ok := raw.(bool)
			if !ok {
				return nil, nil, fmt.Errorf("mount `shift` must be a boolean")
			}
			e.Shift = &b
		}
		entries = append(entries, e)
	}
	return entries, unknown, nil
}

// SocketEntry forwards a host unix socket into the container via an Incus proxy
// device (the secret/endpoint stays on the host; only the socket crosses in).
// It generalizes SSH agent forwarding; the SSH agent (`[ssh] forward_agent`)
// remains a built-in case synthesized at setup time.
type SocketEntry struct {
	Host      string `toml:"host"`      // Host socket path (supports ~ expansion)
	Container string `toml:"container"` // In-container socket path (must be absolute)
	Env       string `toml:"env"`       // Optional env var NAME set to the container path

	// Untrusted/SourcePath are set programmatically (never from TOML) when this
	// entry came from an untrusted, project-scope config file. Forwarding a host
	// socket exposes a host capability, so untrusted entries are gated behind
	// explicit trust (`coi trust`), like escaping mounts.
	Untrusted  bool   `toml:"-"`
	SourcePath string `toml:"-"`
}

// CredentialEntry represents a single host credential source to copy into a
// container: either a reference to a named catalog bundle (see
// internal/tool/credentials), or an ad-hoc host/container file pair.
// Exactly one of Bundle, or Host+Container, must be set.
type CredentialEntry struct {
	Bundle    string `toml:"bundle"`    // catalog bundle name, e.g. "ollama"
	Host      string `toml:"host"`      // ad-hoc host path (supports ~ expansion)
	Container string `toml:"container"` // ad-hoc container path (must be absolute)
	Mode      string `toml:"mode"`      // optional chmod mode, e.g. "0600"

	// Untrusted/SourcePath are set programmatically (never from TOML) when
	// this entry came from an untrusted, project-scope config file. Both
	// forms carry them: a bundle reference names a catalog entry, but the
	// project still chooses which tool's bundle to pull, so it is gated
	// behind `coi trust` like an ad-hoc host/container pair.
	Untrusted  bool   `toml:"-"`
	SourcePath string `toml:"-"`
}

// PortsConfig publishes container TCP ports on the host via Incus proxy
// devices, so agent-started services inside a container are reachable as
// localhost:<port> on the host (#558). Two complementary forms:
//
//   - Pool: N identity-mapped ports per session (host port == container
//     port), allocated per (workspace, slot) — see internal/session
//     AllocateHostPort — and announced to the agent via the sandbox context
//     file and COI_PORTS. Zero per-service declarations: the agent binds
//     any pool port and the user opens the SAME number on localhost.
//   - Map: named entries for services with fixed container ports (e.g. a
//     compose stack's postgres on 5432); host side auto-allocated or pinned.
//
// Allocation is deterministic with no coordination state, so the section is
// safe to share via profiles: parallel slots and different workspaces get
// distinct, stable ports by construction. Pinned host ports are bind-probed
// before any container work and abort the session if taken.
type PortsConfig struct {
	Pool int         `toml:"pool"` // Number of identity-mapped ports to publish (0 = none)
	Map  []PortEntry `toml:"map"`  // Named fixed-container-port publications

	// PoolUntrusted/PoolSourcePath are set programmatically (never from
	// TOML) when the pool value came from an untrusted, project-scope config
	// file; map entries carry their own per-entry flags so mixed
	// trusted+untrusted scopes gate independently. A repo declaring host
	// listeners can squat well-known localhost ports, so untrusted
	// pool/entries are gated behind explicit trust (`coi trust`).
	// PoolTrustedFallback remembers a trusted pool value that an untrusted
	// overlay overwrote, so the trust gate restores it instead of dropping
	// the user's own pool to zero (see mergePortsInto).
	PoolUntrusted       bool   `toml:"-"`
	PoolSourcePath      string `toml:"-"`
	PoolTrustedFallback int    `toml:"-"`
}

// HasPorts reports whether the section declares anything to publish.
func (p *PortsConfig) HasPorts() bool {
	return p != nil && (p.Pool > 0 || len(p.Map) > 0)
}

// PortEntry is one named [[ports.map]] publication.
type PortEntry struct {
	Name      string `toml:"name"`      // Identifier; exposed as COI_PORT_<NAME> (upper-cased)
	Container int    `toml:"container"` // TCP port inside the container (1-65535)
	Host      int    `toml:"host"`      // Optional exact host port (0 = auto per workspace/slot)
	Listen    string `toml:"listen"`    // Host listen address (default "127.0.0.1")

	// Untrusted/SourcePath: set programmatically for entries from an
	// untrusted, project-scope config file (see PortsConfig).
	Untrusted  bool   `toml:"-"`
	SourcePath string `toml:"-"`
}

// LimitsConfig contains resource and time limits for containers
type LimitsConfig struct {
	CPU     CPULimits     `toml:"cpu"`
	Memory  MemoryLimits  `toml:"memory"`
	Disk    DiskLimits    `toml:"disk"`
	Runtime RuntimeLimits `toml:"runtime"`
	Network NetworkLimits `toml:"network"`
}

// NetworkLimits caps the traffic of a session. It is enforced on the host side
// of the instance NIC (Incus limits.egress), where in-container root cannot
// reach it.
type NetworkLimits struct {
	// Egress is the maximum rate of traffic LEAVING the session, summed over
	// all flows and protocols: "<n>kbit", "<n>Mbit" or "<n>Gbit" (bit/s,
	// minimum 64kbit), "" = no cap. A policer, not a shaper.
	Egress string `toml:"egress"`

	// EgressFromProject is true when the Egress in effect was set by an
	// untrusted source (a project config or profile), false when a trusted one
	// set it. It is not TOML: whichever source sets the rate sets it, so a later
	// trusted value clears it. Applying the cap uses it to keep a tighter cap
	// the user set in Incus itself.
	EgressFromProject bool `toml:"-"`
}

// HasAny reports whether any resource limit applied on create
// (limits.InitConfigPairs, limits.ApplyDiskLimits) is set (non-empty string or
// non-zero int). It is the single source of truth for both the shell
// (session.Setup) and run (coi run) launch paths, so a new limit field can
// never be honored on one path but silently dropped on the other. Note:
// Disk.TmpfsSize is deliberately excluded — /tmp sizing is applied separately
// from the resource-limit applier.
func (c *LimitsConfig) HasAny() bool {
	if c == nil {
		return false
	}
	return c.CPU.Count != "" ||
		c.CPU.Allowance != "" ||
		c.CPU.Priority != 0 ||
		c.Memory.Limit != "" ||
		c.Memory.Enforce != "" ||
		c.Memory.Swap != "" ||
		c.Disk.Read != "" ||
		c.Disk.Write != "" ||
		c.Disk.Max != "" ||
		c.Disk.Size != "" ||
		c.Disk.Priority != 0 ||
		c.Network.Egress != "" ||
		IntVal(c.Runtime.MaxProcesses) != 0
}

// CPULimits contains CPU resource limits
type CPULimits struct {
	Count     string `toml:"count"`     // "2", "0-3", "" (unlimited)
	Allowance string `toml:"allowance"` // "50%" (default; relative weight), "25ms/100ms", "100%" (Incus default weight)
	Priority  int    `toml:"priority"`  // 0-10
}

// MemoryLimits contains memory resource limits
type MemoryLimits struct {
	Limit   string `toml:"limit"`   // "512MiB", "2GiB", "80%" (default), "100%" (no limit)
	Enforce string `toml:"enforce"` // "hard" or "soft"
	Swap    string `toml:"swap"`    // "true", "false", or size
}

// DiskLimits contains disk I/O and disk-size resource limits
type DiskLimits struct {
	Read       string `toml:"read"`         // I/O rate: "10MiB/s", "1000iops", "" (unlimited)
	Write      string `toml:"write"`        // I/O rate: "5MiB/s", "1000iops", "" (unlimited)
	Max        string `toml:"max"`          // combined read+write I/O rate limit
	Priority   int    `toml:"priority"`     // 0-10
	Size       string `toml:"size"`         // whole-container rootfs quota: "20GiB", "" (unlimited). Requires a quota-capable pool (btrfs/zfs/lvm); rejected on a dir pool (#728).
	TmpfsSize  string `toml:"tmpfs_size"`   // opt-in RAM-backed /tmp of this size (systemd tmpfs mount): "2GiB", "1024MiB", "" (unset = /tmp stays disk-backed; use [limits.disk] size to bound total disk — #728)
	TmpMaxSize string `toml:"tmp_max_size"` // above this, the least recently used files in /tmp are removed: "4GiB", "0" (off), "" (unset = 4GiB)
	TmpMaxAge  string `toml:"tmp_max_age"`  // files in /tmp unused this long are removed: "7d", "12h", "0" (off), "" (unset = 7d)
}

// RuntimeLimits contains time-based and process limits
type RuntimeLimits struct {
	MaxDuration  string `toml:"max_duration"`  // "2h", "30m", "1h30m", "" (unlimited); coi run stopped at it exits 124; a project config or profile cannot lengthen it
	MaxProcesses *int   `toml:"max_processes"` // default 10000, 0 = unlimited; a pointer so an explicit 0 overrides an earlier limit; a project config or profile cannot raise or lift it
	AutoStop     *bool  `toml:"auto_stop"`     // auto-stop when limit reached, default true; a project config or profile cannot switch it off
	StopGraceful *bool  `toml:"stop_graceful"` // graceful vs force stop
	// RestartOnMaxDuration starts an attached coi shell stopped at
	// max_duration again (--resume): a persistent container restarts, an
	// ephemeral one is replaced. Default false. A project config or profile
	// cannot switch it on.
	RestartOnMaxDuration *bool `toml:"restart_on_max_duration"`
	// StopIdleWait delays the max_duration stop of a coi shell session until
	// its tmux session had no user input for this long ("30s"); "" or "0"
	// stops at once. StopIdleMaxWait caps the delay ("" = 15m). A project
	// config or profile cannot lengthen either.
	StopIdleWait    string `toml:"stop_idle_wait"`
	StopIdleMaxWait string `toml:"stop_idle_max_wait"`
}

// DefaultStopIdleMaxWait caps the stop_idle_wait delay when
// stop_idle_max_wait is unset.
const DefaultStopIdleMaxWait = 15 * time.Minute

// StopIdleWaits parses stop_idle_wait and stop_idle_max_wait. wait is 0 when
// the stop does not wait for an idle session.
func (r *RuntimeLimits) StopIdleWaits() (wait, maxWait time.Duration, err error) {
	if r == nil {
		return 0, 0, nil
	}
	if r.StopIdleWait != "" {
		if wait, err = time.ParseDuration(r.StopIdleWait); err != nil || wait < 0 {
			return 0, 0, fmt.Errorf("invalid stop_idle_wait %q (examples: '30s', '2m'; '0' = off)", r.StopIdleWait)
		}
	}
	maxWait = DefaultStopIdleMaxWait
	if r.StopIdleMaxWait != "" {
		if maxWait, err = time.ParseDuration(r.StopIdleMaxWait); err != nil || maxWait <= 0 {
			return 0, 0, fmt.Errorf("invalid stop_idle_max_wait %q (a positive duration, e.g. '15m')", r.StopIdleMaxWait)
		}
	}
	return wait, maxWait, nil
}

// IsRestartOnMaxDurationEnabled reports whether [limits.runtime]
// restart_on_max_duration is on. Defaults to false when unset.
func (r *RuntimeLimits) IsRestartOnMaxDurationEnabled() bool {
	return r != nil && r.RestartOnMaxDuration != nil && *r.RestartOnMaxDuration
}

// NFTMonitoringConfig contains nftables-based network monitoring settings
type NFTMonitoringConfig struct {
	Enabled            *bool  `toml:"enabled"`               // Enable nftables monitoring
	RateLimitPerSecond int    `toml:"rate_limit_per_second"` // Limit log volume (default 100)
	DNSQueryThreshold  int    `toml:"dns_query_threshold"`   // Alert if >N queries/min (default 100)
	LogDNSQueries      *bool  `toml:"log_dns_queries"`       // Separate DNS logging (default true)
	LimaHost           string `toml:"lima_host"`             // Lima host for macOS (e.g., "lima-default")
}

// ReverseShellOneLinerPolicy is the [monitoring] reverse_shell_one_liners
// value set: how interpreter one-liner reverse-shell matches are treated.
// An unset or unknown value behaves as critical.
type ReverseShellOneLinerPolicy string

// The reverse_shell_one_liners modes, strictest first.
const (
	ReverseShellOneLinerCritical ReverseShellOneLinerPolicy = "critical"
	ReverseShellOneLinerWarn     ReverseShellOneLinerPolicy = "warn"
	ReverseShellOneLinerOff      ReverseShellOneLinerPolicy = "off"
)

// MonitoringConfig contains security monitoring settings. From an untrusted
// project config only values that tighten monitoring apply; weakening values
// are ignored (see sanitizeUntrustedMonitoring).
type MonitoringConfig struct {
	Enabled                   *bool               `toml:"enabled"`                      // Enable background monitoring
	AutoPauseOnHigh           *bool               `toml:"auto_pause_on_high"`           // Pause container on high-severity threats
	AutoKillOnCritical        *bool               `toml:"auto_kill_on_critical"`        // Kill container on critical threats; a persistent one is paused instead
	PollIntervalSec           int                 `toml:"poll_interval_sec"`            // How often to collect stats; a project config cannot change it (see sanitizeUntrustedMonitoring)
	FileReadThresholdMB       float64             `toml:"file_read_threshold_mb"`       // MB read in poll interval before alert; not checked while a session's monitor starts up (at most 30 s)
	FileReadRateMBPerSec      float64             `toml:"file_read_rate_mb_per_sec"`    // MB/sec sustained rate before alert; not checked while a session's monitor starts up (at most 30 s)
	ProcessCountThreshold     int                 `toml:"process_count_threshold"`      // Max processes before fork-bomb alert (0 = disabled)
	ProcessSpawnRateThreshold *int                `toml:"process_spawn_rate_threshold"` // Max processes spawned per poll interval (0 = disabled, nil = inherit default)
	AuditLogRetentionDays     *int                `toml:"audit_log_retention_days"`     // Days to keep audit log entries; the log is one file per UTC day and older day files are deleted whole (entries can live up to a day past this). 0 = keep everything (pruning off); nil = inherit (the shipped default profile sets 30)
	ForensicsOnKill           *bool               `toml:"forensics_on_kill"`            // Copy the container for forensics before an auto-kill deletes it (opt-in; default: false)
	ReverseShellOneLiners     *string             `toml:"reverse_shell_one_liners"`     // Severity for interpreter one-liner reverse-shell matches (python -c, perl -e, ...): "critical" (default, auto-kill), "warn" (audit only), or "off" (do not flag). A Python one-liner whose every visible address is loopback never rises above HIGH, in every mode. #842
	RejectedBurstThreshold    int                 `toml:"rejected_burst_threshold"`     // Firewall-rejected attempts are WARNING; to this many distinct destinations within rejected_burst_window_sec, HIGH (default 10)
	RejectedBurstWindowSec    int                 `toml:"rejected_burst_window_sec"`    // Window for rejected_burst_threshold (default 60)
	CanaryFiles               *bool               `toml:"canary_files"`                 // Plant decoy credential files in the code user's home; needs enabled = true (default: false)
	CanaryPaths               *[]string           `toml:"canary_paths"`                 // Decoys to plant, relative to the code user's home; replaces the built-in set, [] = none, nil = the built-in set. Trusted scope only; read it with EffectiveCanaryPaths
	NFT                       NFTMonitoringConfig `toml:"nft"`                          // nftables network monitoring
}

// defaultCanaryPaths are the decoys planted when canary_paths is not set. No
// tool opens these names by itself: the AWS SDKs read ~/.aws/credentials and
// ssh only the default ~/.ssh/id_* names.
var defaultCanaryPaths = []string{"password.txt", ".aws/credentials.bak", ".ssh/id_rsa_prod"}

// IsCanaryFilesEnabled reports whether decoy files are switched on. They are
// planted only when monitoring is enabled too.
func (m *MonitoringConfig) IsCanaryFilesEnabled() bool {
	return m != nil && BoolVal(m.CanaryFiles)
}

// EffectiveCanaryPaths returns the decoys to plant, relative to the code
// user's home, without duplicates: canary_paths when set, an empty list
// included, else the built-in set.
func (m *MonitoringConfig) EffectiveCanaryPaths() []string {
	if m == nil || m.CanaryPaths == nil {
		return cloneSlice(defaultCanaryPaths)
	}
	return MergeStringSliceUnique(nil, *m.CanaryPaths)
}

// IsForensicsOnKillEnabled reports whether the responder should preserve a
// forensic copy of the container before an auto-kill deletes it. Defaults to
// FALSE (opt-in): an auto-kill fires exactly when the container's state is
// most worth investigating, but preserving a copy leaves a stopped container
// behind on every kill, so it is opt-in rather than a surprising default. Set
// [monitoring] forensics_on_kill = true to keep the evidence for
// investigation instead of just the audit log.
func (m *MonitoringConfig) IsForensicsOnKillEnabled() bool {
	return m != nil && m.ForensicsOnKill != nil && *m.ForensicsOnKill
}

// SudoAllowed reports whether Coi may invoke `sudo` for network operations.
// Defaults to true; set `[network] use_sudo = false` to opt out (no sudoers
// rule required, at the cost of restricted/allowlist enforcement).
func (n *NetworkConfig) SudoAllowed() bool {
	return n == nil || n.UseSudo == nil || *n.UseSudo
}
