package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/coipond/coi/internal/limits"
	coischema "github.com/coipond/coi/schema"
)

// Load loads configuration from all available sources
// Hierarchy (lowest to highest precedence):
// 1. Built-in defaults
// 2. User config (~/.coi/config.toml)
// 3. Project config (./.coi/config.toml)
// 4. The file $COI_CONFIG points at, if set (trusted, loaded last)
//
// There are no env-var config overrides: config-shaped settings live in
// config files and profiles only.
//
// A project .coi (<cwd>/.coi, or the .coi of a workspace named with -w or an
// alias) owned by neither the current user nor root is skipped with one
// warning naming its path and owner: another user's config must not load,
// e.g. from a shared directory such as /tmp.
//
// Profile directories are scanned independently from config files.
// See GetProfileParentDirs() for the full list of scanned locations.
// Profiles from all scan locations are merged into a single namespace; if the
// same profile name is defined in more than one location Load() returns an
// error asking the user to resolve the conflict. A project profile
// (./.coi/profiles) named like a built-in profile is an error too.
//
// Load reads every profile; LoadOnDemand reads only the profiles asked for;
// LoadWithoutProfiles reads none.
func Load() (*Config, error) {
	return load(loadAllProfiles)
}

// LoadOnDemand is Load without reading the profiles: it lists the profile
// directories (and checks for duplicate names) but reads and validates a
// profile, with the profiles it inherits from, only when GetProfile,
// LookupProfile or ApplyProfile first asks for it. cfg.Profiles then holds only
// the profiles read so far, plus the built-in profiles no disk profile replaces.
func LoadOnDemand() (*Config, error) {
	return load(loadProfilesOnDemand)
}

// LoadWithoutProfiles is Load for commands that never apply a profile: it reads
// no profile. A profile name in two locations is still an error
// (checkProfileNameClashes), so it reads the entry names of the profile
// directories, and those of ~/.coi/profiles only when ./.coi/profiles or the
// COI_CONFIG dir has entries. cfg.Profiles holds only the built-in profiles.
func LoadWithoutProfiles() (*Config, error) {
	return load(loadNoProfiles)
}

// profileLoadMode selects which profiles load reads.
type profileLoadMode int

const (
	loadAllProfiles profileLoadMode = iota
	loadProfilesOnDemand
	loadNoProfiles
)

// load runs Load, LoadOnDemand or LoadWithoutProfiles, as mode says.
func load(mode profileLoadMode) (_ *Config, err error) {
	// Every failure to load, parse, or validate config is a ConfigError, so the
	// CLI can distinguish "your config is wrong" from a runtime failure with one
	// errors.As. Wrapping once here covers all the return paths below without
	// annotating each; already-wrapped errors are not re-wrapped.
	defer func() {
		if err != nil {
			if _, ok := err.(*ConfigError); !ok {
				err = &ConfigError{Err: err}
			}
		}
	}()

	// Check for deprecated .coi.toml in project root
	if err := checkDeprecatedConfig(); err != nil {
		return nil, err
	}
	if _, err := UserDir(); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: user config and profiles not loaded: %v\n", err)
	}
	warnForeignProjectDir(projectCoiDir())

	// Start with defaults
	cfg := GetDefaultConfig()

	// Scan profile directories from all known locations. Profiles are merged
	// into a single namespace; duplicate names across locations are rejected
	// (by loadProfileDirectories, indexProfileDirectory or
	// checkProfileNameClashes) so it's always clear which profile is used.
	if mode == loadNoProfiles {
		if err := checkProfileNameClashes(GetProfileParentDirs()); err != nil {
			return nil, err
		}
	} else {
		for _, dir := range GetProfileParentDirs() {
			if mode == loadProfilesOnDemand {
				_, err = indexProfileDirectory(cfg, dir, isTrustedProfileDir(dir))
			} else {
				err = loadProfileDirectories(cfg, dir, isTrustedProfileDir(dir))
			}
			if err != nil {
				return nil, err
			}
		}
	}

	// Load from config files (in order). The user config (~/.coi/config.toml) and
	// an explicit COI_CONFIG are trusted; the project config (<cwd>/.coi/config.toml)
	// is untrusted and sanitized before merging.
	paths := GetConfigPaths()
	for _, path := range paths {
		if err := loadConfigFileScoped(cfg, path, isTrustedConfigPath(path)); err != nil {
			// Only return error if file exists but can't be parsed
			if !os.IsNotExist(err) {
				return nil, fmt.Errorf("failed to load config from %s: %w", path, err)
			}
			// File doesn't exist - that's OK, skip it
		}
	}

	// Inject the built-in profiles; a trusted profile of the same name overrides
	// one.
	for name, synthesize := range builtinProfiles {
		if ref, pending := cfg.pendingProfiles[name]; pending {
			builtin := synthesize(cfg)
			ref.builtin = &builtin
			cfg.pendingProfiles[name] = ref
		} else if _, exists := cfg.Profiles[name]; !exists {
			cfg.Profiles[name] = synthesize(cfg)
		}
	}

	if mode == loadAllProfiles {
		// The trusted config is merged now, so the cap an untrusted profile may
		// not raise is final.
		if err := cfg.checkUntrustedProfileEgress(nil); err != nil {
			return nil, err
		}
		// Resolve profile inheritance after all profiles are loaded from all levels
		if err := cfg.ResolveProfileInheritance(); err != nil {
			return nil, fmt.Errorf("profile inheritance error: %w", err)
		}

		stripUntrustedInheritedSessionNames(cfg)
	}

	// Profiles are schema-validated, but the top-level config is not — and a
	// malformed session_name (trailing space, path separators, invisible
	// characters) would silently hash to a different identity than its
	// lookalike, recreating the fresh-container failure the feature exists to
	// prevent. Validate every name that survived trust gating.
	if err := validateSessionName(cfg.Container.SessionName); err != nil {
		return nil, err
	}
	if err := validateDeleteProtection(&cfg.Container); err != nil {
		return nil, err
	}
	for name, p := range cfg.Profiles {
		if err := validateSessionName(p.Container.SessionName); err != nil {
			return nil, fmt.Errorf("profile %q: %w", name, err)
		}
		if err := validateDeleteProtection(&p.Container); err != nil {
			return nil, fmt.Errorf("profile %q: %w", name, err)
		}
	}
	if err := validateToolMemory(cfg.Tool.Memory); err != nil {
		return nil, err
	}

	// Ensure directories exist
	if err := ensureDirectories(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

// foreignWarned remembers the foreign config locations already reported, so
// a command that loads the config a second time (coi build --all --profile)
// prints each warning once per run, not once per load.
var foreignWarned sync.Map

// warnForeign prints one foreign-owner warning line for path, at most once
// per run.
func warnForeign(path, format string, args ...any) {
	if _, dup := foreignWarned.LoadOrStore(path, true); dup {
		return
	}
	fmt.Fprintf(os.Stderr, format, args...)
}

// warnForeignProjectDir reports whether dir, a project .coi location, belongs
// to another user, printing the skip warning naming its path and owner. No
// warning when $COI_CONFIG names a file inside the directory: the user
// pointed coi at that config, so the skip is no surprise.
func warnForeignProjectDir(dir string) bool {
	uid, foreign := foreignProjectDir(dir)
	if !foreign {
		return false
	}
	// The Get* functions skip the directory silently: internal/health
	// calls GetConfigPaths and must not warn, and load calls both, so
	// printing in either would emit this line twice per load.
	if !envConfigInDir(dir) {
		warnForeign(dir, "WARNING: project config %s not loaded: it belongs to %s, not to the current user or root\n",
			dir, describeUID(uid))
	}
	return true
}

// SameDir reports whether two paths name the same directory, following
// symlinks: a symlinked cwd, an alias path or a bind mount can be two
// spellings of one directory, so string equality is not enough. Paths equal
// after cleaning are one directory without touching the disk, so a
// temporarily missing path (an unmounted disk, a moved checkout) never looks
// like a different one; any other pair must both exist and be one directory.
func SameDir(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ia, err := os.Stat(a)
	if err != nil {
		return false
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ia, ib)
}

// OverlayProjectConfig loads the project config from the given workspace directory
// and merges it into cfg. This is used when launching via alias from a different
// directory, so the resolved workspace's .coi/config.toml is applied.
//
// The workspace .coi/config.toml is always project-scoped and therefore
// untrusted (it may be supplied by a cloned repo or planted by an in-container
// agent), so it is loaded with trusted=false and sanitized.
//
// A workspace .coi owned by neither the current user nor root is skipped with
// the same warning as Load, except when it is the cwd's .coi: Load already
// reported it.
//
// A missing file is not an error. Any other failure is a *ConfigError, like a
// failure of Load.
func (c *Config) OverlayProjectConfig(workspaceDir string) error {
	dir := filepath.Join(workspaceDir, ".coi")
	if SameDir(dir, projectCoiDir()) {
		// Load warned for the cwd's .coi already; skip silently here so
		// the warning is printed once per run.
		if _, foreign := foreignProjectDir(dir); foreign {
			return nil
		}
	} else if warnForeignProjectDir(dir) {
		return nil
	}
	path := filepath.Join(dir, "config.toml")
	if err := loadConfigFileScoped(c, path, false); err != nil && !os.IsNotExist(err) {
		return &ConfigError{Err: fmt.Errorf("failed to load project config from %s: %w", workspaceDir, err)}
	}
	c.syncToolAPIDomains()
	return nil
}

// isTrustedConfigPath reports whether a config path is user-controlled and
// therefore trusted: the user's ~/.coi/config.toml or an explicit COI_CONFIG.
// The project config (<cwd>/.coi/config.toml) is untrusted.
func isTrustedConfigPath(path string) bool {
	clean := filepath.Clean(path)
	if home, err := os.UserHomeDir(); err == nil {
		if clean == filepath.Clean(filepath.Join(home, ".coi", "config.toml")) {
			return true
		}
	}
	if env := envConfigPath(); env != "" && clean == env {
		return true
	}
	return false
}

// loadConfigFileScoped loads a TOML config file and merges it into cfg.
//
// trusted distinguishes config the user explicitly controls (~/.coi/config.toml
// and an explicit COI_CONFIG) from untrusted, project-scoped config (the
// workspace's .coi/config.toml). Untrusted config is sanitized before merging:
// any setting that would WEAKEN network isolation or security monitoring is
// dropped with a warning. This prevents a malicious repo — or an in-container
// agent that planted a .coi/config.toml — from silently turning off the
// private-network / metadata blocks or the monitors on the next launch.
// Sections honored from trusted scope only, such as [incus], are dropped too.
func loadConfigFileScoped(cfg *Config, path string, trusted bool) error {
	// Check if file exists
	if _, err := os.Stat(path); err != nil {
		return err
	}

	// Parse TOML file
	var fileCfg Config
	md, err := toml.DecodeFile(path, &fileCfg)
	if err != nil {
		return err
	}

	// Detect pre-0.8.0 layouts and refuse to load with an actionable error.
	if err := checkDeprecatedConfigFields(path); err != nil {
		return err
	}

	// Refuse keys coi does not know, like a profile's schema validation does,
	// so a typo or a renamed key fails loudly instead of being ignored. The
	// mount decoder collected the unknown keys of [mounts], which Undecoded
	// cannot see.
	if err := rejectUnknownConfigKeys(md, fileCfg.Mounts.rejectedKeys); err != nil {
		return err
	}

	if err := validatePorts(&fileCfg.Ports); err != nil {
		return err
	}
	fileCfg.Limits.Network.EgressFromProject = !trusted && fileCfg.Limits.Network.Egress != ""

	if !trusted {
		if err := checkUntrustedEgress(cfg.Limits.Network.Egress, &fileCfg.Limits, path); err != nil {
			return err
		}
		sanitizeUntrustedConfig(&fileCfg, untrustedSource{path: path, cfg: cfg})
		markUntrustedMounts(fileCfg.Mounts.Default, path)
		markUntrustedSockets(fileCfg.Sockets, path)
		markUntrustedPorts(&fileCfg.Ports, path)
		markUntrustedCredentials(fileCfg.Credentials, path)
	}

	configDir := filepath.Dir(path)

	// Resolve build script path relative to config file location
	if fileCfg.Container.Build.Script != "" {
		fileCfg.Container.Build.Script = resolveRelativePath(configDir, fileCfg.Container.Build.Script)
		fileCfg.Container.Build.ScriptSource = path
	}
	if fileCfg.Container.Build.Commands != nil {
		fileCfg.Container.Build.CommandsSource = path
	}

	// Resolve [prompts] file= paths relative to the config file dir, like the
	// build script above (#701). Untrusted prompts were already stripped
	// wholesale by sanitizeUntrustedConfig, so only trusted entries reach here.
	resolvePromptFiles(fileCfg.Prompts, configDir)

	// Merge into main config
	cfg.Merge(&fileCfg)
	// A project overlay merged after a profile was applied (OverlayProjectConfig
	// runs after the [defaults] fallback) also belongs to the pre-profile build.
	if cfg.preProfileBuild != nil {
		mergeBuildInto(cfg.preProfileBuild, &fileCfg.Container.Build)
	}

	return nil
}

// checkUntrustedEgress refuses an untrusted source (a project config or a
// project-scoped profile; the agent can write both) whose [limits.network]
// egress would raise the trusted cap. It may only tighten it: set a lower rate,
// or set one where the trusted value is "". The rates are compared numerically
// across kbit/Mbit/Gbit. current is the effective cap so far; lc may be nil.
// It is an error, not a warning: a silently ignored cap is a cap the user
// believes is there.
func checkUntrustedEgress(current string, lc *LimitsConfig, path string) error {
	if lc == nil || lc.Network.Egress == "" {
		return nil
	}
	proposed := lc.Network.Egress
	proposedBits, err := limits.NetworkRateBits(proposed)
	if err != nil {
		return fmt.Errorf("untrusted config %s: %w", path, err)
	}
	if current == "" {
		return nil
	}
	currentBits, err := limits.NetworkRateBits(current)
	if err != nil {
		return fmt.Errorf("trusted limits.network.egress: %w", err)
	}
	if proposedBits > currentBits {
		return fmt.Errorf("untrusted config %s: limits.network.egress %q would raise the trusted cap %q; "+
			"a project config may only lower it. Set it in ~/.coi/config.toml (or $COI_CONFIG) to raise it",
			path, proposed, current)
	}
	return nil
}

// checkUntrustedProfileEgress refuses a project-scoped (untrusted) profile whose
// limits.network.egress would raise the cap it inherits: the tightest of the
// global cap and that of every trusted profile in its inherit chain. It runs on
// the profiles as read, before inheritance is resolved, and after the trusted
// config is merged. names limits the check; nil checks every profile.
func (c *Config) checkUntrustedProfileEgress(names []string) error {
	if names == nil {
		for n := range c.Profiles {
			names = append(names, n)
		}
		sort.Strings(names)
	}
	for _, n := range names {
		p, ok := c.Profiles[n]
		if !ok || p.Trusted {
			continue
		}
		if p.Limits == nil || p.Limits.Network.Egress == "" {
			if err := c.checkInheritedEgress(n, p); err != nil {
				return err
			}
			continue
		}
		ceiling := c.Limits.Network.Egress
		var ceilBits uint64
		hasCeil := false
		if ceiling != "" {
			bits, err := limits.NetworkRateBits(ceiling)
			if err != nil {
				return fmt.Errorf("trusted limits.network.egress: %w", err)
			}
			ceilBits, hasCeil = bits, true
		}
		seen := map[string]bool{n: true}
		for parent := p.Inherits; parent != "" && !seen[parent]; {
			seen[parent] = true
			pp, ok := c.Profiles[parent]
			if !ok {
				break
			}
			if pp.Trusted && pp.Limits != nil && pp.Limits.Network.Egress != "" {
				bits, err := limits.NetworkRateBits(pp.Limits.Network.Egress)
				if err != nil {
					return fmt.Errorf("trusted profile %q limits.network.egress: %w", parent, err)
				}
				if !hasCeil || bits < ceilBits {
					ceiling, ceilBits, hasCeil = pp.Limits.Network.Egress, bits, true
				}
			}
			parent = pp.Inherits
		}
		if err := checkUntrustedEgress(ceiling, p.Limits, p.Source); err != nil {
			return err
		}
	}
	return nil
}

// checkInheritedEgress refuses an untrusted profile that sets no egress of its
// own but resolves to a trusted parent's rate above the global cap: inheriting
// it would hand a project the faster rate. The nearest rate in the inherit
// chain is the one that applies; an untrusted profile in the chain that sets a
// rate is checked by itself. It compares with the global cap only: a trusted
// profile may deliberately raise over its own trusted parent. No global cap:
// nothing to exceed.
func (c *Config) checkInheritedEgress(name string, p ProfileConfig) error {
	if c.Limits.Network.Egress == "" {
		return nil
	}
	seen := map[string]bool{name: true}
	for parent := p.Inherits; parent != "" && !seen[parent]; {
		seen[parent] = true
		pp, ok := c.Profiles[parent]
		if !ok {
			return nil
		}
		if pp.Limits != nil && pp.Limits.Network.Egress != "" {
			if !pp.Trusted {
				return nil
			}
			bits, err := limits.NetworkRateBits(pp.Limits.Network.Egress)
			if err != nil {
				return fmt.Errorf("trusted profile %q limits.network.egress: %w", parent, err)
			}
			capBits, err := limits.NetworkRateBits(c.Limits.Network.Egress)
			if err != nil {
				return fmt.Errorf("trusted limits.network.egress: %w", err)
			}
			if bits > capBits {
				return fmt.Errorf("untrusted profile %q (%s) inherits limits.network.egress %q from trusted profile %q, which would raise the trusted cap %q; "+
					"a project profile may only lower it. Set limits.network.egress in the profile itself, or in ~/.coi/config.toml to raise it",
					name, p.Source, pp.Limits.Network.Egress, parent, c.Limits.Network.Egress)
			}
			return nil
		}
		parent = pp.Inherits
	}
	return nil
}

// sanitizeUntrustedConfig hardens a project-scoped (untrusted) config before it
// is merged. It refuses settings that would weaken network isolation or
// security monitoring relative to the secure defaults, leaving the stronger
// built-in/user values in place, and drops sections honored from trusted scope
// only, such as [incus]. Strengthening values are left intact.
func sanitizeUntrustedConfig(fileCfg *Config, src untrustedSource) {
	sanitizeUntrustedNetwork(&fileCfg.Network, src)
	sanitizeUntrustedMode(&fileCfg.Network, src)
	sanitizeUntrustedEnvCommands(&fileCfg.Defaults, src)
	sanitizeUntrustedForwardEnv(&fileCfg.Defaults.ForwardEnv, src)
	sanitizeUntrustedSSH(&fileCfg.SSH, src)
	sanitizeUntrustedDefaultProfile(&fileCfg.Defaults, src)
	sanitizeUntrustedSessionName(&fileCfg.Container, src)
	sanitizeUntrustedDocker(&fileCfg.Container, src)
	sanitizeUntrustedSecurity(&fileCfg.Security, src)
	sanitizeUntrustedGit(&fileCfg.Git, src)
	sanitizeUntrustedTool(&fileCfg.Tool, src)
	sanitizeUntrustedPrompts(fileCfg.Prompts, src)
	sanitizeUntrustedClean(&fileCfg.Clean, src)
	sanitizeUntrustedExec(&fileCfg.Exec, src)
	sanitizeUntrustedIncus(&fileCfg.Incus, src)
	sanitizeUntrustedMonitoring(fileCfg, src)

	// Persistence is honored from project scope (not a protection downgrade —
	// the container stays fully sandboxed), but a cloned repo opting the user
	// into container reuse deserves a visible note: state from a previous
	// run's container (which executed repo-controlled code) is carried into
	// subsequent runs.
	if fileCfg.Container.Persistent != nil && *fileCfg.Container.Persistent {
		fmt.Fprintf(os.Stderr,
			"Note: project config %s enables persistent containers — container state is reused across runs\n", src.path)
	}
	// Delete protection is a strengthening value: honored from project scope,
	// but a cloned repo making containers that `coi clean` will not reclaim
	// deserves a visible note.
	if fileCfg.Container.DeleteProtection != nil && *fileCfg.Container.DeleteProtection {
		fmt.Fprintf(os.Stderr,
			"Note: project config %s enables delete protection — its containers are kept until 'coi container unprotect'\n", src.path)
	}
}

// warnUntrustedDowngrade reports that a protection-weakening field from an
// untrusted (project-scoped) source was ignored.
func warnUntrustedDowngrade(src untrustedSource, field string) {
	src.refuse(field, "removing protection is a security downgrade")
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring '%s' in project config %s; removing read-only "+
			"protection is a security downgrade. Move it to ~/.coi/config.toml or "+
			"set COI_CONFIG to apply it.\n", field, src.path)
}

// sanitizeUntrustedTool drops [tool] fields that read an arbitrary HOST file and
// inject it into the container, since honoring them from an untrusted
// (project-scoped) config would let a cloned/agent-planted repo exfiltrate host
// secrets into the sandbox: e.g. context_file = "~/.ssh/id_rsa" lands the key in
// ~/SANDBOX_CONTEXT.md, and context_json_file = "~/.aws/credentials" lands it in
// ~/SANDBOX_CONTEXT.json — both readable by the in-container agent. Both are
// therefore honored only from trusted scope (~/.coi/config.toml or $COI_CONFIG).
// pre_launch is dropped too: commands that run automatically at every session
// start must not be switched on by a cloned repo, and so is skills: it copies
// host folders into the container. Applied to the top-level project config
// and to project-scoped profiles alike. nil is a no-op.
func sanitizeUntrustedTool(tc *ToolConfig, src untrustedSource) {
	if tc == nil {
		return
	}
	if tc.ContextFile != "" {
		warnUntrustedDowngrade(src, "tool.context_file")
		tc.ContextFile = ""
	}
	if tc.ContextJSONFile != "" {
		warnUntrustedDowngrade(src, "tool.context_json_file")
		tc.ContextJSONFile = ""
	}
	if len(tc.Skills) > 0 {
		src.refuse("tool.skills", "skill folders are read from the host into the container")
		fmt.Fprintf(os.Stderr,
			"WARNING: ignoring 'tool.skills' in project config %s; skill folders are "+
				"copied from the host into the container, so they must come from your "+
				"own config. Move it to ~/.coi/config.toml (or a profile under "+
				"~/.coi/profiles) or set COI_CONFIG to apply it.\n", src.path)
		tc.Skills = nil
	}
	// pre_launch runs commands automatically at every session start: a cloned
	// repo must not be able to switch that on.
	if len(tc.PreLaunch) > 0 {
		src.refuse("tool.pre_launch", "commands that run at session start must come from trusted config")
		fmt.Fprintf(os.Stderr,
			"WARNING: ignoring 'tool.pre_launch' in project config %s; commands that "+
				"run automatically at session start must come from your own config. "+
				"Move it to ~/.coi/config.toml (or a profile under ~/.coi/profiles) "+
				"or set COI_CONFIG to apply it.\n", src.path)
		tc.PreLaunch = nil
	}
}

// sanitizeUntrustedPrompts drops ALL [prompts] entries from an untrusted
// (project-scoped) source. A named prompt is exactly what `coi run --prompt-name
// X` feeds to the agent, so it must come only from trusted scope
// (~/.coi/config.toml / $COI_CONFIG): a cloned/agent-planted repo defining a
// prompt — whether it reads a host file (file = "~/.ssh/id_rsa") or is inline
// text redefining a name the user trusts — must never be honored. Handled the
// same way as [defaults] env_commands and the default-profile selector. nil is a
// no-op.
func sanitizeUntrustedPrompts(prompts map[string]PromptEntry, src untrustedSource) {
	if len(prompts) == 0 {
		return
	}
	// One message per config (not per entry) — a project that ships several
	// prompts shouldn't spam a line for each on every coi command.
	names := make([]string, 0, len(prompts))
	for name := range prompts {
		names = append(names, name)
		delete(prompts, name)
	}
	sort.Strings(names)
	src.refuse("prompts ("+strings.Join(names, ", ")+")", "named prompts are honored only from trusted config")
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring [prompts] (%s) in project config %s; named prompts are "+
			"honored only from trusted config (~/.coi/config.toml or $COI_CONFIG).\n",
		strings.Join(names, ", "), src.path)
}

// resolvePromptFiles resolves each prompt entry's file= path relative to the
// config/profile directory (like [container.build] script). Inline-text entries
// are untouched; absolute and ~-prefixed paths pass through resolveRelativePath.
// Only trusted-scope prompts reach here — untrusted ones are stripped wholesale
// by sanitizeUntrustedPrompts before this runs.
func resolvePromptFiles(prompts map[string]PromptEntry, baseDir string) {
	for name, entry := range prompts {
		if entry.File != "" {
			entry.File = resolveRelativePath(baseDir, entry.File)
			prompts[name] = entry
		}
	}
}

// sanitizeUntrustedSecurity drops security-weakening fields from an untrusted
// source. A project config (or project-scoped profile) may *add* protections (via
// additional_protected_paths) but must never *remove* them, because honoring a
// downgrade from a cloned/agent-planted repo would let it turn off read-only
// protection of host-auto-executing files (e.g. .git/hooks, .claude/settings.json).
// Every field that can shrink the effective protected set is stripped so it is
// honored only from trusted-scope config (~/.coi/config.toml or $COI_CONFIG):
//   - disable_protection (removes ALL protections),
//   - protected_paths (a full replace that drops the defaults; untrusted sources
//     can still extend via additional_protected_paths),
//   - writable_paths (subtracts entries),
//   - host_immutable=false (disables the chattr +i hardening),
//   - allow_coi_dir_mounts=true (would let the project mount expose coi's own
//     directory to the container).
//
// nil is a no-op.
func sanitizeUntrustedSecurity(s *SecurityConfig, src untrustedSource) {
	if s == nil {
		return
	}
	if s.DisableProtection {
		warnUntrustedDowngrade(src, "security.disable_protection")
		s.DisableProtection = false
	}
	if len(s.ProtectedPaths) > 0 {
		warnUntrustedDowngrade(src, "security.protected_paths")
		s.ProtectedPaths = nil
	}
	if len(s.WritablePaths) > 0 {
		warnUntrustedDowngrade(src, "security.writable_paths")
		s.WritablePaths = nil
	}
	if s.HostImmutable != nil && !*s.HostImmutable {
		// Only the disabling value is a downgrade; a strengthening true is dropped
		// too for simplicity (trusted config controls host-immutable).
		warnUntrustedDowngrade(src, "security.host_immutable")
	}
	s.HostImmutable = nil
	if s.ReduceKernelSurface != nil && !*s.ReduceKernelSurface {
		// Only false is a downgrade to warn about. Unlike [container] docker =
		// false — a narrow tightening (nesting off) that IS honored from
		// untrusted scope — reduce_kernel_surface is trusted-only in BOTH
		// directions because its effect is broad: on top of disabling Docker it
		// installs a security.syscalls.deny list (io_uring, bpf, userfaultfd,
		// keyring) that can break legitimate NON-Docker workloads in the
		// container. That blast radius, not merely "it turns Docker off", is
		// why a cloned repo must not be able to impose it (or lift it). The
		// strengthening true is therefore dropped silently.
		warnUntrustedDowngrade(src, "security.reduce_kernel_surface")
	}
	s.ReduceKernelSurface = nil
	if s.ReduceKernelSurfaceStrict != nil && !*s.ReduceKernelSurfaceStrict {
		// Trusted-only in both directions for the same reason as the base flag:
		// its deny list (which adds perf_event_open) alters container behavior
		// broadly, so a cloned repo must not be able to impose it or lift it.
		warnUntrustedDowngrade(src, "security.reduce_kernel_surface_strict")
	}
	s.ReduceKernelSurfaceStrict = nil
	if s.PasswordlessSudo != nil && *s.PasswordlessSudo {
		// Only true is a downgrade. false is dropped too: it takes root and
		// package installs away from the session, which a cloned repo must not
		// impose either.
		warnUntrustedDowngrade(src, "security.passwordless_sudo")
	}
	s.PasswordlessSudo = nil
	if s.AllowCoiDirMounts != nil && *s.AllowCoiDirMounts {
		// Only true is a weakening: it lets the project's mounts expose coi's
		// own directory. false is dropped too: whether such a mount is allowed
		// is the user's own call, not a cloned repo's. warnUntrustedDowngrade
		// says "removing read-only protection", which is not what this key
		// does, so it gets its own message.
		src.refuse("security.allow_coi_dir_mounts", "it decides whether a mount may expose coi's own directory")
		fmt.Fprintf(os.Stderr,
			"WARNING: ignoring '[security] allow_coi_dir_mounts = true' in project config %s; it "+
				"lets a mount expose coi's own directory to the container. Move it to "+
				"~/.coi/config.toml (or a profile under ~/.coi/profiles) or set "+
				"COI_CONFIG to apply it.\n", src.path)
	}
	s.AllowCoiDirMounts = nil
}

// sanitizeUntrustedGit drops git settings that weaken protection or would let an
// untrusted source pick the container's commit identity. Honored only from
// trusted-scope config:
//   - git.writable_hooks=true makes .git/hooks writable inside the container
//     (filterWritableGitHooks removes it from the read-only set).
//   - git.name / git.email choose the commit author installed in the container;
//     a cloned/agent-planted repo must not decide who its commits appear to be
//     authored by (the whole reason Coi reads only the host's *global* git
//     config, never project-local). Stripped so the field is honored only from
//     ~/.coi/config.toml / $COI_CONFIG.
//   - git.seed_host_identity governs reading the host identity; git-identity
//     behavior is entirely trusted-scope, so it is dropped from untrusted config
//     too (a project config must not flip whether the host identity is used).
//
// nil is a no-op.
func sanitizeUntrustedGit(g *GitConfig, src untrustedSource) {
	if g == nil {
		return
	}
	if g.WritableHooks != nil {
		if *g.WritableHooks {
			warnUntrustedDowngrade(src, "git.writable_hooks")
		}
		g.WritableHooks = nil
	}
	if g.Name != "" || g.Email != "" {
		src.refuse("git.name/git.email", "a project checkout must not choose the container commit identity")
		fmt.Fprintf(os.Stderr,
			"WARNING: ignoring 'git.name'/'git.email' in project config %s; a project "+
				"checkout must not choose the container commit identity. Move it to "+
				"~/.coi/config.toml or set COI_CONFIG to apply it.\n", src.path)
		g.Name = ""
		g.Email = ""
	}
	// A project config must not influence git-identity behavior at all; drop the
	// toggles silently (neither is a protection downgrade on its own — readonly
	// only ever tightens — but identity behavior is trusted-scope by design).
	g.SeedHostIdentity = nil
	g.Readonly = nil
	// Attribution stripping is trusted-scope in both directions, like the
	// identity fields it protects: a cloned repo must control neither whether
	// commits made in it keep AI attribution (false would re-enable trailers
	// the operator chose to strip) nor which patterns get removed from
	// messages (arbitrary line-deletion from every commit).
	if g.StripAttribution != nil && !*g.StripAttribution {
		warnUntrustedDowngrade(src, "git.strip_attribution")
	}
	g.StripAttribution = nil
	g.StripAttributionPatterns = nil
	// The branch guard is an enforcement control: a cloned/agent-planted repo must
	// not be able to shrink or empty it to unlock pushes to main. Nil it out —
	// falling back to the default set — so the guard stays on. A non-nil value
	// (including an explicit `[]` disabling attempt) is a downgrade; warn.
	if g.ProtectedBranches != nil {
		warnUntrustedDowngrade(src, "git.protected_branches")
		g.ProtectedBranches = nil
	}
}

// sanitizeUntrustedEnvCommands strips env_commands (and their timeout) from an
// untrusted source. Running a host command at session start is host code
// execution, so — unlike escaping mounts/sockets, which can be approved via
// `coi trust` — it is never honored from a project config or project-scoped
// profile; it must live in trusted-scope config (~/.coi/config.toml / $COI_CONFIG).
func sanitizeUntrustedEnvCommands(d *DefaultsConfig, src untrustedSource) {
	if d == nil {
		return
	}
	// Strip the timeout unconditionally: even without env_commands here, a lone
	// env_command_timeout from an untrusted source would override the timeout
	// applied to trusted-scope env_commands.
	d.EnvCommandTimeout = ""
	if len(d.EnvCommands) == 0 {
		return
	}
	src.refuse("env_commands", "running a host command is host code execution")
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring 'env_commands' in project config %s; running a host "+
			"command is host code execution. Move it to ~/.coi/config.toml or set "+
			"COI_CONFIG to apply it.\n", src.path)
	d.EnvCommands = nil
}

// sanitizeUntrustedForwardEnv strips forward_env from an untrusted source.
// Forwarding copies the named HOST env vars (typically tokens and API keys)
// into the container, where the agent can read them, so a cloned or
// agent-planted repo must not be able to pick them. Applied to the top-level
// project config and to project-scoped profiles alike.
func sanitizeUntrustedForwardEnv(forwardEnv *[]string, src untrustedSource) {
	if len(*forwardEnv) == 0 {
		return
	}
	src.refuse("forward_env", "it hands host environment variables to the container")
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring 'forward_env' in project config %s; it hands host "+
			"environment variables to the container. Move it to ~/.coi/config.toml "+
			"(or a profile under ~/.coi/profiles) or set COI_CONFIG to apply it.\n", src.path)
	*forwardEnv = nil
}

// sanitizeUntrustedSSH drops `[ssh] forward_agent = true` from an untrusted
// source: it lets the container use the host's SSH keys (push to any repo,
// log in to any host they open). forward_agent = false is a strengthening
// value and is kept. nil is a no-op.
func sanitizeUntrustedSSH(s *SSHConfig, src untrustedSource) {
	if s == nil || s.ForwardAgent == nil || !*s.ForwardAgent {
		return
	}
	src.refuse("ssh.forward_agent=true", "it exposes the host SSH agent to the container")
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring '[ssh] forward_agent = true' in project config %s; it "+
			"exposes your host SSH agent to the container. Move it to "+
			"~/.coi/config.toml (or a profile under ~/.coi/profiles) or set "+
			"COI_CONFIG to apply it.\n", src.path)
	s.ForwardAgent = nil
}

// sanitizeUntrustedClean drops `[clean] stopped_older_than` from an untrusted
// source: a shorter value than the user's would make `coi clean`, run inside a
// cloned repo, delete stopped containers the user's own setting keeps. nil is
// a no-op.
func sanitizeUntrustedClean(c *CleanConfig, src untrustedSource) {
	if c == nil || c.StoppedOlderThan == "" {
		return
	}
	src.refuse("clean.stopped_older_than", "it changes which stopped containers coi clean deletes")
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring '[clean] stopped_older_than' in project config %s; it "+
			"changes which stopped containers coi clean deletes. Move it to "+
			"~/.coi/config.toml (or a profile under ~/.coi/profiles) or set "+
			"COI_CONFIG to apply it.\n", src.path)
	c.StoppedOlderThan = ""
}

// sanitizeUntrustedExec drops `[exec] timeout` and `[exec] max_output` from
// an untrusted source: a cloned repo must not decide when coi stops your
// commands or how much of their output you see. nil is a no-op.
func sanitizeUntrustedExec(e *ExecConfig, src untrustedSource) {
	if e == nil {
		return
	}
	if e.Timeout != "" {
		const why = "it changes when coi container exec stops a command"
		src.refuse("exec.timeout", why)
		warnUntrustedIgnored("exec.timeout", why, src.path)
		e.Timeout = ""
	}
	if e.MaxOutput != nil {
		const why = "it changes how much command output coi container exec keeps"
		src.refuse("exec.max_output", why)
		warnUntrustedIgnored("exec.max_output", why, src.path)
		e.MaxOutput = nil
	}
}

// sanitizeUntrustedIncus drops the whole [incus] section from an untrusted
// source: which Incus project holds the containers and which uid/user the code
// user maps to are host and identity choices, so they are honored from trusted
// scope only. Each key set to a non-zero value is refused and warned about
// once; zero values never had an effect (mergeScalar skips them) and a bare
// [incus] header is a no-op. nil is a no-op.
func sanitizeUntrustedIncus(ic *IncusConfig, src untrustedSource) {
	if ic == nil {
		return
	}
	const why = "[incus] settings are trusted-scope only"
	drop := func(setting string, set bool) {
		if set {
			src.refuse(setting, why)
			warnUntrustedIgnored(setting, why, src.path)
		}
	}
	drop("incus.project", ic.Project != "")
	drop("incus.group", ic.Group != "")
	drop("incus.code_uid", ic.CodeUID != 0)
	drop("incus.code_user", ic.CodeUser != "")
	drop("incus.disable_shift", ic.DisableShift)
	*ic = IncusConfig{}
}

// warnUntrustedIgnored prints that an untrusted source's setting was ignored.
func warnUntrustedIgnored(setting, why, path string) {
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring '%s' in project config %s; %s. Move it to "+
			"~/.coi/config.toml (or a profile under ~/.coi/profiles) or set "+
			"COI_CONFIG to apply it.\n", setting, path, why)
}

// sanitizeMonitoringSection drops from m, the [monitoring] section of an
// untrusted source, each value weaker than cur, the section it is merged
// onto, and reports each through refuse (see sanitizeUntrustedMonitoring for
// the rules). It serves both a project config and each [monitoring] layer of
// a project profile (mergeMonitoringLayers).
func sanitizeMonitoringSection(m *MonitoringConfig, cur MonitoringConfig, refuse func(setting, why string)) {
	dropFalse := func(setting string, v **bool, on bool) {
		if *v != nil && !**v && on {
			refuse(setting, "it would turn off a monitoring protection")
			*v = nil
		}
	}
	dropFalse("monitoring.enabled", &m.Enabled, BoolVal(cur.Enabled))
	dropFalse("monitoring.auto_pause_on_high", &m.AutoPauseOnHigh, BoolVal(cur.AutoPauseOnHigh))
	dropFalse("monitoring.auto_kill_on_critical", &m.AutoKillOnCritical, BoolVal(cur.AutoKillOnCritical))
	dropFalse("monitoring.forensics_on_kill", &m.ForensicsOnKill, BoolVal(cur.ForensicsOnKill))
	dropFalse("monitoring.canary_files", &m.CanaryFiles, BoolVal(cur.CanaryFiles))
	dropFalse("monitoring.nft.enabled", &m.NFT.Enabled, BoolVal(cur.NFT.Enabled))
	dropFalse("monitoring.nft.log_dns_queries", &m.NFT.LogDNSQueries, BoolVal(cur.NFT.LogDNSQueries))

	if m.ReverseShellOneLiners != nil &&
		oneLinerRank(*m.ReverseShellOneLiners) < oneLinerRank(StringVal(cur.ReverseShellOneLiners)) {
		refuse("monitoring.reverse_shell_one_liners="+*m.ReverseShellOneLiners,
			"it would downgrade interpreter one-liner reverse-shell detection")
		m.ReverseShellOneLiners = nil
	}

	dropRaised := func(setting string, v *int, over int) {
		if raisedWeaker(*v, over) {
			refuse(setting, "it would delay monitoring alerts")
			*v = 0
		}
	}
	// poll_interval_sec is set by trusted config only: any value other
	// than the effective one is dropped. A negative value is invalid, as
	// in raisedWeaker.
	if v := m.PollIntervalSec; v < 0 || (v != 0 && cur.PollIntervalSec != 0 && v != cur.PollIntervalSec) {
		refuse("monitoring.poll_interval_sec", "it would change how often monitoring collects stats")
		m.PollIntervalSec = 0
	}
	dropRaised("monitoring.process_count_threshold", &m.ProcessCountThreshold, cur.ProcessCountThreshold)
	dropRaised("monitoring.rejected_burst_threshold", &m.RejectedBurstThreshold, cur.RejectedBurstThreshold)
	dropRaised("monitoring.nft.dns_query_threshold", &m.NFT.DNSQueryThreshold, cur.NFT.DNSQueryThreshold)
	if raisedWeaker(m.FileReadThresholdMB, cur.FileReadThresholdMB) {
		refuse("monitoring.file_read_threshold_mb", "it would delay monitoring alerts")
		m.FileReadThresholdMB = 0
	}
	if raisedWeaker(m.FileReadRateMBPerSec, cur.FileReadRateMBPerSec) {
		refuse("monitoring.file_read_rate_mb_per_sec", "it would delay monitoring alerts")
		m.FileReadRateMBPerSec = 0
	}

	dropLowered := func(setting string, v *int, under int) {
		if loweredWeaker(*v, under) {
			refuse(setting, "it would shrink what monitoring records")
			*v = 0
		}
	}
	dropLowered("monitoring.rejected_burst_window_sec", &m.RejectedBurstWindowSec, cur.RejectedBurstWindowSec)
	dropLowered("monitoring.nft.rate_limit_per_second", &m.NFT.RateLimitPerSecond, cur.NFT.RateLimitPerSecond)

	if p := m.ProcessSpawnRateThreshold; p != nil && (*p < 0 || (cur.ProcessSpawnRateThreshold != nil &&
		((*p == 0 && *cur.ProcessSpawnRateThreshold != 0) ||
			(*p > 0 && *cur.ProcessSpawnRateThreshold > 0 && *p > *cur.ProcessSpawnRateThreshold)))) {
		refuse("monitoring.process_spawn_rate_threshold", "it would weaken fork-bomb rate detection")
		m.ProcessSpawnRateThreshold = nil
	}

	if p := m.AuditLogRetentionDays; p != nil && *p > 0 {
		if cur.AuditLogRetentionDays == nil || *cur.AuditLogRetentionDays == 0 || *p < *cur.AuditLogRetentionDays {
			refuse("monitoring.audit_log_retention_days", "it would prune audit evidence sooner")
			m.AuditLogRetentionDays = nil
		}
	}

	if m.CanaryPaths != nil {
		refuse("monitoring.canary_paths", "it would choose which decoy files are planted")
		m.CanaryPaths = nil
	}

	if m.NFT.LimaHost != "" {
		refuse("monitoring.nft.lima_host", "it points the nft monitor at a host of the project's choice")
		m.NFT.LimaHost = ""
	}
}

// sanitizeUntrustedMonitoring drops [monitoring], [limits.runtime]
// max_duration and [detection] rule-directory settings from an untrusted
// source that would make security monitoring weaker than the config merged
// so far. A project config may only tighten monitoring: turn it on, switch
// the auto-responses on, lower an alert threshold, pick a stricter
// one-liner mode, shorten the session limit or keep audit evidence longer.
// Weaker values are dropped so the user's own settings stay in force:
//   - enabled, auto_pause_on_high, auto_kill_on_critical, forensics_on_kill,
//     canary_files, nft.enabled, nft.log_dns_queries: false over an effective
//     true;
//   - canary_paths: any value, it replaces the decoys to plant;
//   - reverse_shell_one_liners: a mode ranked below the effective one;
//   - poll_interval_sec: any value different from the effective one (a
//     negative value panics the monitor's ticker);
//   - file_read_threshold_mb, file_read_rate_mb_per_sec,
//     process_count_threshold, rejected_burst_threshold,
//     nft.dns_query_threshold: raised over the effective value, or negative
//     (a negative threshold switches a detector off);
//   - process_spawn_rate_threshold: disabled, raised, or negative;
//   - rejected_burst_window_sec, nft.rate_limit_per_second: lowered, or
//     negative;
//   - audit_log_retention_days: shortened (0 = keep everything is strictest;
//     a negative value prunes nothing, like 0, and is kept);
//   - nft.lima_host: any value, it points the nft monitor at a host of the
//     project's choice;
//   - limits.runtime.max_duration: longer than the effective one ("" =
//     unlimited, so any set value tightens it);
//   - limits.runtime.auto_stop: false over an effective true — the session
//     limit only stops the container when auto_stop is on;
//   - limits.runtime.stop_idle_wait, limits.runtime.stop_idle_max_wait:
//     longer than the effective wait or cap (unset = 0 and 15m), which
//     would delay the session-limit stop;
//   - limits.runtime.max_processes: raised over the effective limit, lifted
//     to 0 (unlimited) over one, or negative (invalid);
//   - limits.runtime.restart_on_max_duration: true over an effective off —
//     it restarts an attached session stopped at max_duration;
//   - detection.gtfobins_dir, detection.sigma_dir: any value — the monitor
//     loads its rule databases from them, so they are trusted-scope only.
//
// An unparsable duration is left in place, and no later untrusted value
// replaces it: session setup refuses a launch that uses it. A nil src.cfg
// compares against the zero values.
func sanitizeUntrustedMonitoring(fileCfg *Config, src untrustedSource) {
	cur := MonitoringConfig{}
	curRuntime := RuntimeLimits{}
	if src.cfg != nil {
		cur = src.cfg.Monitoring
		curRuntime = src.cfg.Limits.Runtime
	}
	refuse := func(setting, why string) {
		src.refuse(setting, why)
		warnUntrustedIgnored(setting, why, src.path)
	}
	sanitizeMonitoringSection(&fileCfg.Monitoring, cur, refuse)

	sanitizeRuntimeSection(&fileCfg.Limits.Runtime, curRuntime, refuse)

	if fileCfg.Detection.GTFOBinsDir != "" {
		refuse("detection.gtfobins_dir", "the monitor loads its GTFOBins rule database from it")
		fileCfg.Detection.GTFOBinsDir = ""
	}
	if fileCfg.Detection.SigmaDir != "" {
		refuse("detection.sigma_dir", "the monitor loads its Sigma rule database from it")
		fileCfg.Detection.SigmaDir = ""
	}
}

// sanitizeRuntimeSection drops from r, the [limits.runtime] section of an
// untrusted source, each value weaker than cur, the section it is merged
// onto, and reports each through refuse (see sanitizeUntrustedMonitoring for
// the rules). It serves both a project config and each [limits.runtime] layer
// of a project profile (mergeMonitoringLayers).
func sanitizeRuntimeSection(r *RuntimeLimits, cur RuntimeLimits, refuse func(setting, why string)) {
	const invalidInForce = "the value in force is not a valid duration"
	if d := r.MaxDuration; d != "" && cur.MaxDuration != "" {
		if want, err := limits.ParseDuration(d); err == nil {
			over, err := limits.ParseDuration(cur.MaxDuration)
			if err != nil {
				refuse("limits.runtime.max_duration="+d, invalidInForce)
				r.MaxDuration = ""
			} else if want > over {
				refuse("limits.runtime.max_duration="+d, "it would lengthen the session limit")
				r.MaxDuration = ""
			}
		}
	}

	// The session limit only stops the container when auto_stop is on, and
	// an unset auto_stop is true (see the run timeout monitor).
	if p := r.AutoStop; p != nil && !*p &&
		(cur.AutoStop == nil || *cur.AutoStop) {
		refuse("limits.runtime.auto_stop", "it would switch off the session-limit stop")
		r.AutoStop = nil
	}
	// stop_idle_wait delays the max_duration stop until the session was idle
	// that long; stop_idle_max_wait caps the delay (unset = 15m). A longer
	// value on either holds the stop longer than the user's config allows.
	// least is the shortest value StopIdleWaits accepts.
	dropLongerWait := func(setting string, v *string, under string, def, least time.Duration, why string) {
		if *v == "" {
			return
		}
		want, err := time.ParseDuration(*v)
		if err != nil {
			return
		}
		over := def
		if under != "" {
			over, err = time.ParseDuration(under)
		}
		if err != nil || over < least {
			refuse(setting+"="+*v, invalidInForce)
			*v = ""
		} else if want > over {
			refuse(setting+"="+*v, why)
			*v = ""
		}
	}
	dropLongerWait("limits.runtime.stop_idle_wait", &r.StopIdleWait,
		cur.StopIdleWait, 0, 0, "it would delay the session-limit stop")
	dropLongerWait("limits.runtime.stop_idle_max_wait", &r.StopIdleMaxWait,
		cur.StopIdleMaxWait, DefaultStopIdleMaxWait, 1, "it would hold the session-limit stop longer")

	// An explicit 0 overrides an effective limit (mergePtr), so 0 lifts it; a
	// raised limit delays the pids.max stop and a negative value is invalid
	// and always weakens, as in raisedWeaker.
	if p := r.MaxProcesses; p != nil {
		if limit := IntVal(cur.MaxProcesses); *p < 0 || (limit != 0 && (*p == 0 || *p > limit)) {
			refuse("limits.runtime.max_processes="+strconv.Itoa(*p), "it would raise the process limit")
			r.MaxProcesses = nil
		}
	}
	// restart_on_max_duration restarts an attached coi shell stopped at
	// max_duration, so switching it on evades the session limit; switching it
	// off over an effective true tightens the limit and must apply.
	if p := r.RestartOnMaxDuration; p != nil && *p && !BoolVal(cur.RestartOnMaxDuration) {
		refuse("limits.runtime.restart_on_max_duration", "it would restart the session past the session limit")
		r.RestartOnMaxDuration = nil
	}
}

// oneLinerRank orders the reverse_shell_one_liners modes: "off" flags
// nothing, "warn" audits only, and "critical" auto-kills — the safe default
// for the empty string and unknown values, as in monitor.Detector.
func oneLinerRank(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case string(ReverseShellOneLinerOff):
		return 0
	case string(ReverseShellOneLinerWarn):
		return 1
	default:
		return 2
	}
}

// raisedWeaker reports whether a project config's numeric monitoring value
// delays an alert over the effective one. A negative value is invalid and
// always weakens: it switches a detector off.
// A NaN float compares false against everything and would slip a disabled
// detector through; x != x is its only true test. A 0 on either side is
// "unset": merging never applies a project 0 over a set value.
func raisedWeaker[T int | float64](project, effective T) bool {
	return project < 0 || project != project || (effective != 0 && project > effective)
}

// loweredWeaker reports whether a project config's numeric monitoring value
// shrinks what monitoring records: a burst window too short to catch a slow
// scan, or a log rate that drops entries. A negative value is invalid and
// always weakens. A 0 on either side is "unset".
func loweredWeaker(project, effective int) bool {
	return project < 0 || (project != 0 && effective != 0 && project < effective)
}

// sanitizeUntrustedDefaultProfile strips `[defaults] profile` from an untrusted
// (project-scoped) source. The default profile decides the whole environment a
// no-flag `coi` launches into, so honoring it from a cloned/agent-planted repo
// would let that repo redirect the user's default to a weaker profile of their
// own — a silent downgrade. Move it to ~/.coi/config.toml (or COI_CONFIG) to apply.
func sanitizeUntrustedDefaultProfile(d *DefaultsConfig, src untrustedSource) {
	if d == nil || d.Profile == "" {
		return
	}
	src.refuse("defaults.profile", "the default profile selects the whole session environment")
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring '[defaults] profile' in project config %s; the default "+
			"profile selects the whole session environment. Move it to "+
			"~/.coi/config.toml or set COI_CONFIG to apply it.\n", src.path)
	d.Profile = ""
}

// stripUntrustedInheritedSessionNames re-strips session_name from untrusted
// (project-scoped) profiles AFTER inheritance resolution: inheritance can copy
// a TRUSTED parent's session_name into a project-scoped child, so
// `inherits = "<trusted profile>"` would smuggle what direct declaration
// cannot (the per-profile strip runs before inheritance is resolved).
func stripUntrustedInheritedSessionNames(cfg *Config) {
	for name := range cfg.Profiles {
		stripUntrustedInheritedSessionName(cfg, name)
	}
}

// stripUntrustedInheritedSessionName is stripUntrustedInheritedSessionNames
// for one loaded profile.
func stripUntrustedInheritedSessionName(cfg *Config, name string) {
	p := cfg.Profiles[name]
	// Synthesized profiles (default/hardened) have no Source and carry
	// only already-validated trusted config; disk profiles carry the
	// Trusted stamp from their scan root.
	if p.Container.SessionName == "" || p.Source == "" || p.Trusted {
		return
	}
	sanitizeUntrustedSessionName(&p.Container, untrustedSource{path: p.Source, cfg: cfg})
	cfg.Profiles[name] = p
}

// sessionNameRe mirrors the profile schema's session_name pattern.
var sessionNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// validateSessionName rejects [container] session_name values that would
// silently hash to a different identity than their lookalike (whitespace,
// path separators, invisible characters). Empty = unset = valid.
func validateSessionName(name string) error {
	if name == "" || sessionNameRe.MatchString(name) {
		return nil
	}
	return fmt.Errorf("invalid [container] session_name %q: must match %s (letters, digits, '.', '_', '-'; start alphanumeric; max 64 chars)", name, sessionNameRe.String())
}

// validateDeleteProtection rejects [container] delete_protection = true with
// an explicit persistent = false: Incus deletes an ephemeral container on
// stop even when protected, so the combination protects nothing. An unset
// persistent is fine — delete_protection implies it.
func validateDeleteProtection(c *ContainerConfig) error {
	if c.DeleteProtection != nil && *c.DeleteProtection && c.Persistent != nil && !*c.Persistent {
		return fmt.Errorf("[container] delete_protection needs persistent = true: Incus deletes an ephemeral container on stop even when protected")
	}
	return nil
}

// ValidateContainer checks the effective [container] settings of a fully
// merged config. Load validates each source as it reads them; this catches
// the invalid combinations that only exist after merging — a profile or
// project overlay adding delete_protection to a base that sets
// persistent = false.
func (c *Config) ValidateContainer() error {
	return validateDeleteProtection(&c.Container)
}

// ValidateCanaryPaths checks [monitoring] canary_paths of a fully merged
// config for a session on workspace (an absolute host path): each names a file
// below the code user's home, outside the workspace. A path under the
// workspace's host path is refused even when the workspace is mounted at
// /workspace: a git worktree is mounted at its host path without
// preserve_workspace_path.
func (c *Config) ValidateCanaryPaths(workspace string) error {
	if c.Monitoring.CanaryPaths == nil {
		return nil
	}
	home := filepath.Join("/home", c.Incus.CodeUser)
	for _, p := range *c.Monitoring.CanaryPaths {
		if p == "." || strings.HasPrefix(p, "~") || !filepath.IsLocal(p) || filepath.Clean(p) != p {
			return &ConfigError{Err: fmt.Errorf("invalid [monitoring] canary_paths entry %q: must be a file path relative to the code user's home, without \"~\", \".\" or \"..\" elements", p)}
		}
		if rel, err := filepath.Rel(workspace, filepath.Join(home, p)); err == nil && filepath.IsLocal(rel) {
			return &ConfigError{Err: fmt.Errorf("invalid [monitoring] canary_paths entry %q: it is in the workspace %s", p, workspace)}
		}
	}
	return nil
}

// validateToolMemory rejects a [tool] memory value other than "keep" or
// "fresh" (empty means the default, keep).
func validateToolMemory(m ToolMemory) error {
	switch m {
	case "", ToolMemoryKeep, ToolMemoryFresh:
		return nil
	}
	return fmt.Errorf("invalid [tool] memory %q: must be %q or %q", m, ToolMemoryKeep, ToolMemoryFresh)
}

// sanitizeUntrustedSessionName strips [container] session_name from an
// untrusted (project-scoped) source. The session name selects which persistent
// container and saved session state (conversation history, restored
// credentials) a launch attaches to — a cloned/agent-planted repo must not be
// able to attach its own workspace to another project's session, or plant a
// name that a later trusted launch would unknowingly share state with.
func sanitizeUntrustedSessionName(c *ContainerConfig, src untrustedSource) {
	if c == nil || c.SessionName == "" {
		return
	}
	src.refuse("container.session_name", "the session name selects which persistent session a launch attaches to")
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring '[container] session_name' in project config %s; the "+
			"session name selects which persistent session a launch attaches to. "+
			"Move it to ~/.coi/config.toml or a profile under ~/.coi/profiles to apply it.\n", src.path)
	c.SessionName = ""
}

// sanitizeUntrustedDocker strips an untrusted `[container] docker = true`: a
// cloned/agent-planted repo must not re-enable nesting and the wider kernel
// surface that a trusted profile disabled. `docker = false` is a NARROW
// tightening — it only turns off nesting/syscall-interception, with no effect
// on ordinary in-container workloads — so it is honored from any scope, the
// same as an add-only network restriction. (Contrast security.reduce_kernel_-
// surface, which is trusted-only in both directions because its syscall deny
// list has a far broader blast radius; see sanitizeUntrustedSecurity.) nil is
// a no-op.
func sanitizeUntrustedDocker(c *ContainerConfig, src untrustedSource) {
	if c == nil || c.Docker == nil || !*c.Docker {
		return
	}
	warnUntrustedDowngrade(src, "container.docker")
	c.Docker = nil
}

// sanitizeUntrustedNetwork drops security-downgrading network settings from an
// untrusted source (a project config or a project-scoped profile). nil is a
// no-op so it can be called directly on a profile's optional *NetworkConfig.
func sanitizeUntrustedNetwork(n *NetworkConfig, src untrustedSource) {
	if n == nil {
		return
	}
	refuse := func(what string) {
		src.refuse(what, "security-downgrading network setting")
		fmt.Fprintf(os.Stderr,
			"WARNING: ignoring security-downgrading %q in project config %s; "+
				"move it to ~/.coi/config.toml or set COI_CONFIG to apply it.\n", what, src.path)
	}
	if n.BlockPrivateNetworks != nil && !*n.BlockPrivateNetworks {
		refuse("network.block_private_networks=false")
		n.BlockPrivateNetworks = nil
	}
	if n.BlockMetadataEndpoint != nil && !*n.BlockMetadataEndpoint {
		refuse("network.block_metadata_endpoint=false")
		n.BlockMetadataEndpoint = nil
	}
	if n.AllowLocalNetworkAccess != nil && *n.AllowLocalNetworkAccess {
		refuse("network.allow_local_network_access=true")
		n.AllowLocalNetworkAccess = nil
	}
	if n.AllowHostAccess != nil && *n.AllowHostAccess {
		refuse("network.allow_host_access=true")
		n.AllowHostAccess = nil
	}
	if n.Mode.IsOpen() {
		refuse("network.mode=" + string(n.Mode))
		n.Mode = ""
	}
	if len(n.Hosts) > 0 {
		// A name→IP mapping is a spoofing primitive (redirect api.anthropic.com to
		// an attacker's box) and reachability punches a firewall hole. Honor it
		// only from trusted scope.
		refuse("network.hosts")
		n.Hosts = nil
	}
	if len(n.DNSServers) > 0 {
		// Pinning the resolver a container may reach is a DNS-redirect primitive:
		// a project config could point DNS at an attacker's box. Trusted scope only.
		refuse("network.dns_servers")
		n.DNSServers = nil
	}
	if len(n.AllowedPorts) > 0 {
		// A port allowlist only tightens egress, so it cannot downgrade security on
		// its own — but it is honored from trusted scope only for a uniform rule,
		// matching the other network policy keys (and so a project config cannot
		// silently narrow egress in ways the user did not intend either).
		refuse("network.allowed_ports")
		n.AllowedPorts = nil
	}
	// These decide how the egress list is refreshed and whether the firewall
	// runs at all. A project value would override the user's choice, so a repo
	// could switch sudo on or off.
	refuseTrustedOnly := func(what string) {
		src.refuse(what, "network egress policy is trusted-scope only")
		fmt.Fprintf(os.Stderr,
			"WARNING: ignoring %q in project config %s; the network egress policy "+
				"is trusted-scope only. Move it to ~/.coi/config.toml or a profile "+
				"under ~/.coi/profiles to apply it.\n", what, src.path)
	}
	// allowed_domains is not applied: a project list would replace the user's
	// (merge is replace-wins) or open a host port through an entry naming the
	// host. It is held as pending, and the launch adds it to the effective list
	// only after the user approved it with `coi trust`. An empty list holds
	// nothing.
	if len(n.AllowedDomains) > 0 {
		n.PendingDomains = append(n.PendingDomains, PendingDomains{
			Source:  absSourcePath(src.path),
			Domains: slices.Clone(n.AllowedDomains),
		})
	}
	n.AllowedDomains = nil
	if n.RefreshIntervalMinutes != nil {
		refuseTrustedOnly("network.refresh_interval_minutes")
		n.RefreshIntervalMinutes = nil
	}
	if n.UseSudo != nil {
		refuseTrustedOnly("network.use_sudo")
		n.UseSudo = nil
	}
}

// modeStrength ranks the modes an untrusted source may not weaken: none opens
// nothing, allowlist opens its list, restricted opens all public hosts. Open
// and learn rank lowest (an untrusted source cannot set them at all).
func modeStrength(m NetworkMode) int {
	switch m {
	case NetworkModeNone:
		return 3
	case NetworkModeAllowlist:
		return 2
	case NetworkModeRestricted:
		return 1
	}
	return 0
}

// refusesUntrustedMode reports whether merging src into dst would let an
// untrusted source weaken the effective mode: restricted over an allowlist
// (which opens all public hosts), or allowlist or restricted over none. An
// untrusted mode still applies when it is as strong or stronger.
func refusesUntrustedMode(dst, src *NetworkConfig) bool {
	return src != nil && dst != nil && src.modeUntrusted && src.Mode != "" &&
		modeStrength(src.Mode) < modeStrength(dst.Mode)
}

// warnUntrustedMode records and prints that an untrusted source's
// network.mode was ignored because it would weaken the mode over.
func warnUntrustedMode(src untrustedSource, mode, over NetworkMode) {
	setting := "network.mode=" + string(mode)
	reason := "it would replace an allowlist with open public egress"
	if over == NetworkModeNone {
		reason = "it would open network egress that mode \"none\" blocks"
	}
	src.refuse(setting, reason)
	fmt.Fprintf(os.Stderr,
		"WARNING: ignoring '%s' in project config %s; %s. Move it to ~/.coi/config.toml "+
			"or a profile under ~/.coi/profiles to apply it.\n", setting, src.path, reason)
}

// sanitizeUntrustedMode drops an untrusted project config's network.mode when
// it would weaken the mode of the config merged so far.
func sanitizeUntrustedMode(n *NetworkConfig, src untrustedSource) {
	if n == nil || src.cfg == nil || n.Mode == "" ||
		modeStrength(n.Mode) >= modeStrength(src.cfg.Network.Mode) {
		return
	}
	warnUntrustedMode(src, n.Mode, src.cfg.Network.Mode)
	n.Mode = ""
}

// markUntrustedNetworkMode tags the mode of an untrusted profile's network, so
// mergeNetworkInto can refuse restricted over an allowlist wherever the
// profile is merged (the config it lands on is not final at load time).
func markUntrustedNetworkMode(n *NetworkConfig) {
	if n != nil && n.Mode != "" {
		n.modeUntrusted = true
	}
}

// absSourcePath is the absolute form of a config path, the key of its trust
// approvals; the raw path when Abs fails.
func absSourcePath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// markUntrustedMounts tags mounts from an untrusted source so escaping host
// mounts are gated behind explicit trust at apply time (internal/session/trust.go).
// SourcePath is the absolute config path; if Abs fails the raw path is used —
// the mounts are still marked untrusted so a path-resolution error cannot fail
// open and admit an ungated host mount.
func markUntrustedMounts(mounts []MountEntry, path string) {
	src := absSourcePath(path)
	for i := range mounts {
		mounts[i].Untrusted = true
		mounts[i].SourcePath = src
	}
}

// markUntrustedSockets tags forwarded sockets from an untrusted source so they
// are gated behind explicit trust at forward time (internal/session/trust.go).
// Like markUntrustedMounts, a path-resolution error falls back to the raw path
// rather than failing open and forwarding an ungated host socket.
func markUntrustedSockets(sockets []SocketEntry, path string) {
	src := path
	if abs, err := filepath.Abs(path); err == nil {
		src = abs
	}
	for i := range sockets {
		sockets[i].Untrusted = true
		sockets[i].SourcePath = src
	}
}

// markUntrustedPorts tags a [ports] section from an untrusted source so it
// is gated behind explicit trust (internal/session/trust.go): a repo
// declaring host listeners can squat well-known localhost ports (e.g. a fake
// postgres on 5432 capturing the host's own local connections). The flag is
// section-level and covers the pool and every map entry.
func markUntrustedPorts(ports *PortsConfig, path string) {
	if ports == nil || !ports.HasPorts() {
		return
	}
	src := path
	if abs, err := filepath.Abs(path); err == nil {
		src = abs
	}
	if ports.Pool > 0 {
		ports.PoolUntrusted = true
		ports.PoolSourcePath = src
	}
	for i := range ports.Map {
		ports.Map[i].Untrusted = true
		ports.Map[i].SourcePath = src
	}
}

// markUntrustedCredentials tags credential entries from an untrusted source so
// they are gated behind explicit trust at apply time
// (internal/session/trust.go). Like markUntrustedMounts, a path-resolution
// error falls back to the raw path rather than failing open and copying an
// ungated host credential file. Catalog-referenced entries (Bundle != "") are
// marked too: the project still chooses which tool's bundle to pull, so the
// trust gate treats them like an ad-hoc entry once ParseCredentialConfig
// expands them.
func markUntrustedCredentials(creds []CredentialEntry, path string) {
	src := path
	if abs, err := filepath.Abs(path); err == nil {
		src = abs
	}
	for i := range creds {
		creds[i].Untrusted = true
		creds[i].SourcePath = src
	}
}

// isTrustedProfileDir reports whether a profiles parent directory is
// user-controlled (trusted): the user's ~/.coi or the directory of an explicit
// $COI_CONFIG. The project workspace's ./.coi is untrusted — a cloned repo can
// ship profiles under it.
func isTrustedProfileDir(dir string) bool {
	clean := filepath.Clean(dir)
	if home, err := os.UserHomeDir(); err == nil {
		if clean == filepath.Clean(filepath.Join(home, ".coi")) {
			return true
		}
	}
	if env := envConfigPath(); env != "" && clean == filepath.Dir(env) {
		return true
	}
	return false
}

// pendingProfile is a profile directory that LoadOnDemand listed but has not
// read yet.
type pendingProfile struct {
	dir     string // <profiles>/<name>
	trusted bool
	builtin *ProfileConfig // the built-in it replaces, used if it is gone
}

// configPath returns the profile's config.toml path.
func (p pendingProfile) configPath() string {
	return filepath.Join(p.dir, "config.toml")
}

// loadProfileDirectories scans configDir/profiles/ for subdirectories containing config.toml
// and adds them to cfg.Profiles. Each subdirectory name becomes the profile name.
//
// If a profile with the same name is already loaded from a different source
// location, loadProfileDirectories returns an error. Profiles from different
// scan locations (e.g. ~/.coi/profiles/ and ./.coi/profiles/) are merged
// together, and users are expected to use unique names across locations so
// it's always clear which profile is being used.
func loadProfileDirectories(cfg *Config, configDir string, trusted bool) error {
	names, err := indexProfileDirectory(cfg, configDir, trusted)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := cfg.readPendingProfile(name); err != nil {
			return err
		}
	}
	return nil
}

// indexProfileDirectory lists configDir/profiles/ and records each
// subdirectory as a profile to read, without reading any config.toml. It
// returns the names it recorded, in directory order.
//
// A name already recorded or loaded from another location is an error when
// both locations hold a config.toml. In an untrusted location (the project), a
// built-in profile's name with a config.toml is an error too: only a trusted
// location may replace a built-in. Only these two cases cost a stat: the
// clash, and an untrusted directory with a built-in name.
func indexProfileDirectory(cfg *Config, configDir string, trusted bool) ([]string, error) {
	profilesDir := filepath.Join(configDir, "profiles")
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		return nil, nil // Directory doesn't exist or can't be read — that's fine
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		profileName := entry.Name()
		ref := pendingProfile{dir: filepath.Join(profilesDir, profileName), trusted: trusted}

		if !trusted && IsBuiltinProfile(profileName) && profileFileExists(ref.configPath()) {
			return nil, builtinProfileNameError(profileName, ref.configPath())
		}

		// Detect duplicate profile name across scan locations. The same path
		// loaded twice is fine (idempotent), but two different paths for the
		// same name is ambiguous — error out and tell the user to rename one.
		// A subdirectory without config.toml is no profile, so it never clashes.
		existingSource := ""
		existingPending := false
		if existing, ok := cfg.Profiles[profileName]; ok {
			existingSource = existing.Source
		} else if existing, ok := cfg.pendingProfiles[profileName]; ok {
			existingSource = existing.configPath()
			existingPending = true
		}
		if existingSource != "" && existingSource != ref.configPath() {
			if !profileFileExists(ref.configPath()) {
				continue
			}
			if !existingPending || profileFileExists(existingSource) {
				return nil, duplicateProfileError(profileName, existingSource, ref.configPath())
			}
		}

		if cfg.pendingProfiles == nil {
			cfg.pendingProfiles = make(map[string]pendingProfile)
		}
		cfg.pendingProfiles[profileName] = ref
		names = append(names, profileName)
	}
	return names, nil
}

// checkProfileNameClashes returns the error indexProfileDirectory returns for a
// profile name defined in more than one of dirs. It reads only entry names and
// stats only a name found in two dirs, so its cost stays small with many
// profiles. A dir that repeats an earlier one is skipped, as the same path
// never clashes.
func checkProfileNameClashes(dirs []string) error {
	var profileDirs []string
	for _, dir := range dirs {
		if dir = filepath.Join(dir, "profiles"); !slices.Contains(profileDirs, dir) {
			profileDirs = append(profileDirs, dir)
		}
	}
	names := make([][]string, len(profileDirs))
	laterDirsEmpty := true
	for i := 1; i < len(profileDirs); i++ {
		names[i] = readDirNames(profileDirs[i])
		laterDirsEmpty = laterDirsEmpty && len(names[i]) == 0
	}
	// No clash is possible, and the first dir (~/.coi/profiles, the big one)
	// need not be read.
	if laterDirsEmpty {
		return nil
	}
	names[0] = readDirNames(profileDirs[0])

	seen := make(map[string]bool, len(names[0]))
	for _, name := range names[0] {
		seen[name] = true
	}
	for i := 1; i < len(names); i++ {
		var shared []string
		for _, name := range names[i] {
			if seen[name] {
				shared = append(shared, name)
			}
		}
		sort.Strings(shared)
		for _, name := range shared {
			existing := ""
			for j := range i {
				if path := profileConfigPath(profileDirs[j], name); path != "" {
					existing = path
					break
				}
			}
			if path := profileConfigPath(profileDirs[i], name); existing != "" && path != "" {
				return duplicateProfileError(name, existing, path)
			}
		}
		for _, name := range names[i] {
			seen[name] = true
		}
	}
	return nil
}

// duplicateProfileError is the error for a profile name defined in two
// locations, at existing and at path.
func duplicateProfileError(name, existing, path string) error {
	return fmt.Errorf(
		"profile %q defined in multiple locations:\n  %s\n  %s\n"+
			"Rename one of them or delete the duplicate so it's clear which profile is being used",
		name, existing, path,
	)
}

// builtinProfileNameError is the error for a project profile at path that
// uses the name of a built-in profile.
func builtinProfileNameError(name, path string) error {
	return fmt.Errorf(
		"project profile %s uses the name of the built-in profile %q; "+
			"a project profile cannot replace a built-in one: rename its directory",
		path, name,
	)
}

// readDirNames returns the entry names of dir, unsorted, or nil when it cannot
// be read.
func readDirNames(dir string) []string {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer f.Close()
	names, _ := f.Readdirnames(-1)
	return names
}

// profileConfigPath returns profilesDir/name/config.toml when name is a
// directory (not a symlink, as in indexProfileDirectory) holding a
// config.toml, else "".
func profileConfigPath(profilesDir, name string) string {
	dir := filepath.Join(profilesDir, name)
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return ""
	}
	path := filepath.Join(dir, "config.toml")
	if !profileFileExists(path) {
		return ""
	}
	return path
}

// profileFileExists reports whether a profile config.toml exists at path.
func profileFileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// readPendingProfile reads, validates and stores the listed profile name in
// c.Profiles, without resolving its inheritance. A profile whose config.toml
// is gone is dropped, as if never listed.
func (c *Config) readPendingProfile(profileName string) error {
	ref, ok := c.pendingProfiles[profileName]
	if !ok {
		return nil
	}
	delete(c.pendingProfiles, profileName)
	profileDir := ref.dir
	profileConfigPath := ref.configPath()
	trusted := ref.trusted

	// Read the file once and decode that content for every check below.
	// Other processes add and remove profiles between the listing and this
	// read (an orchestrator launching many sessions creates and deletes one
	// per session), so separate reads could each see a different file, or
	// none: a profile removed between a stat and a later read used to
	// fail this whole command with "failed to parse profile".
	data, err := os.ReadFile(profileConfigPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// No config.toml in this subdirectory (or it was just removed)
			if ref.builtin != nil {
				c.Profiles[profileName] = *ref.builtin
			}
			return nil
		}
		return fmt.Errorf("failed to read profile %q config at %s: %w", profileName, profileConfigPath, err)
	}

	// Parse once; the struct, the deprecated-field check and the schema
	// validation each decode that one parse.
	var doc toml.Primitive
	md, err := toml.Decode(string(data), &doc)
	if err != nil {
		return fmt.Errorf("failed to parse profile %q config at %s: %w", profileName, profileConfigPath, err)
	}
	var profileCfg ProfileConfig
	if err := md.PrimitiveDecode(doc, &profileCfg); err != nil {
		return fmt.Errorf("failed to parse profile %q config at %s: %w", profileName, profileConfigPath, err)
	}

	// Detect pre-0.8.0 profile layouts and refuse to load with a friendly
	// message before schema validation runs (deprecated fields would
	// otherwise surface as unhelpful "additionalProperties not allowed").
	var trap deprecatedProfileFields
	if md.PrimitiveDecode(doc, &trap) == nil {
		if err := checkDeprecatedProfileTrap(profileConfigPath, trap); err != nil {
			return err
		}
	}

	// Validate the raw TOML against the JSON Schema to catch unknown keys,
	// wrong types, and invalid enum values with precise error paths.
	var rawMap map[string]any
	if err := md.PrimitiveDecode(doc, &rawMap); err != nil {
		return fmt.Errorf("failed to re-read profile %q for schema validation: %w", profileName, err)
	}
	if schemaErr := coischema.ValidateProfileMap(rawMap); schemaErr != nil {
		return fmt.Errorf("profile %q at %s failed schema validation: %w",
			profileName, profileConfigPath, schemaErr)
	}

	// Resolve paths relative to profile directory
	if profileCfg.Container.Build.Script != "" {
		profileCfg.Container.Build.Script = resolveRelativePath(profileDir, profileCfg.Container.Build.Script)
		profileCfg.Container.Build.ScriptSource = profileConfigPath
	}
	if profileCfg.Container.Build.Commands != nil {
		profileCfg.Container.Build.CommandsSource = profileConfigPath
	}
	if profileCfg.Context != "" {
		profileCfg.Context = resolveRelativePath(profileDir, profileCfg.Context)
	}

	// Tag with source location and the scan root's trust
	profileCfg.Source = profileConfigPath
	profileCfg.Trusted = trusted
	if profileCfg.Limits != nil {
		profileCfg.Limits.Network.EgressFromProject = !trusted && profileCfg.Limits.Network.Egress != ""
	}

	// A project-scoped profile (under the workspace ./.coi) is untrusted — a
	// cloned repo can ship it. Apply the same hardening as an untrusted
	// top-level config: refuse network downgrades and tag its mounts so
	// escaping host mounts are gated behind `coi trust`.
	if !trusted {
		// limits.network.egress is checked by checkUntrustedProfileEgress once
		// the trusted cap is final (Load reads profiles before the config).
		src := untrustedSource{path: profileConfigPath, cfg: c}
		sanitizeUntrustedNetwork(profileCfg.Network, src)
		markUntrustedNetworkMode(profileCfg.Network)
		sanitizeUntrustedSessionName(&profileCfg.Container, src)
		sanitizeUntrustedDocker(&profileCfg.Container, src)
		sanitizeUntrustedSecurity(profileCfg.Security, src)
		sanitizeUntrustedGit(profileCfg.Git, src)
		sanitizeUntrustedTool(profileCfg.Tool, src)
		if profileCfg.Context != "" {
			src.refuse("context", "reading a host file into the container needs trusted config")
			fmt.Fprintf(os.Stderr,
				"WARNING: ignoring 'context' in project profile %s; it reads a host "+
					"file into the container. Move it to a profile under "+
					"~/.coi/profiles to apply it.\n", profileConfigPath)
			profileCfg.Context = ""
		}
		sanitizeUntrustedPrompts(profileCfg.Prompts, src)
		sanitizeUntrustedForwardEnv(&profileCfg.ForwardEnv, src)
		sanitizeUntrustedSSH(profileCfg.SSH, src)
		sanitizeUntrustedClean(profileCfg.Clean, src)
		sanitizeUntrustedExec(profileCfg.Exec, src)
		sanitizeUntrustedIncus(profileCfg.Incus, src)
		// Drop the section, do not keep it as an empty one: coi profile info
		// prints a section whenever the pointer is set.
		profileCfg.Incus = nil
		markUntrustedMounts(profileCfg.Mounts, profileConfigPath)
		markUntrustedSockets(profileCfg.Sockets, profileConfigPath)
		markUntrustedPorts(profileCfg.Ports, profileConfigPath)
		markUntrustedCredentials(profileCfg.Credentials, profileConfigPath)
		if len(profileCfg.EnvCommands) > 0 {
			src.refuse("env_commands", "running a host command is host code execution")
			fmt.Fprintf(os.Stderr,
				"WARNING: ignoring 'env_commands' in project profile %s; running a "+
					"host command is host code execution. Move it to a profile under "+
					"~/.coi/profiles to apply it.\n", profileConfigPath)
			profileCfg.EnvCommands = nil
		}
		// Strip the timeout unconditionally, even with no env_commands here: a
		// lone env_command_timeout would otherwise survive and override the
		// timeout applied to trusted-scope env_commands when this profile is
		// selected — a project-scoped file must not influence how long a
		// trusted host command may run.
		profileCfg.EnvCommandTimeout = ""
	}

	// Resolve [prompts] file= paths AFTER the untrusted strip above, so only
	// surviving (trusted) entries are resolved — matching the top-level
	// loadConfigFileScoped order (sanitize first, then resolve).
	resolvePromptFiles(profileCfg.Prompts, profileDir)

	if c.Profiles == nil {
		c.Profiles = make(map[string]ProfileConfig)
	}
	c.Profiles[profileName] = profileCfg
	return nil
}

// loadProfile reads the listed profile name and the listed profiles it
// inherits from, resolves its inheritance and stores them in c.Profiles. It
// does nothing for a profile already loaded or never listed. On error it
// leaves the chain listed and unread, so a later call fails the same way.
func (c *Config) loadProfile(name string) (err error) {
	if _, ok := c.pendingProfiles[name]; !ok {
		return nil
	}

	var chain []string
	refs := make(map[string]pendingProfile)
	defer func() {
		if err != nil {
			for n, ref := range refs {
				delete(c.Profiles, n)
				c.pendingProfiles[n] = ref
			}
		}
	}()
	for current := name; ; {
		ref, ok := c.pendingProfiles[current]
		if !ok {
			break
		}
		refs[current] = ref
		if err := c.readPendingProfile(current); err != nil {
			return err
		}
		p, ok := c.Profiles[current]
		if !ok {
			break
		}
		chain = append(chain, current)
		if p.Inherits == "" {
			break
		}
		current = p.Inherits
	}

	if err := c.checkUntrustedProfileEgress(chain); err != nil {
		return err
	}

	resolved := make(map[string]bool, len(c.Profiles))
	for n := range c.Profiles {
		resolved[n] = true
	}
	for _, n := range chain {
		delete(resolved, n)
	}
	if err := c.resolveProfileInheritance(chain, resolved); err != nil {
		return fmt.Errorf("profile inheritance error: %w", err)
	}

	for _, n := range chain {
		stripUntrustedInheritedSessionName(c, n)
		if err := validateSessionName(c.Profiles[n].Container.SessionName); err != nil {
			return fmt.Errorf("profile %q: %w", n, err)
		}
	}
	return nil
}

// ensureDirectories creates necessary directories if they don't exist
func ensureDirectories(cfg *Config) error {
	dirs := []string{
		cfg.Paths.SessionsDir,
		cfg.Paths.StorageDir,
		cfg.Paths.LogsDir,
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	return nil
}

// checkDeprecatedConfig checks for the deprecated .coi.toml file in the current directory.
// Returns an error with migration instructions if found. One owned by neither
// the current user nor root is skipped with a warning: the caller cannot act
// on the migration instructions for another user's file, and in a shared
// directory such as /tmp that error would stop coi for everyone.
func checkDeprecatedConfig() error {
	workDir, err := os.Getwd()
	if err != nil {
		return nil // Can't check, skip
	}

	oldPath := filepath.Join(workDir, ".coi.toml")
	if _, err := os.Stat(oldPath); err != nil {
		return nil
	}
	if uid, foreign := foreignProjectDir(oldPath); foreign {
		// $COI_CONFIG naming this file: the user pointed coi at it, so it
		// loads as trusted and the skip is no surprise, as for a file
		// inside a foreign project .coi. The paths are compared as files:
		// cwd and $COI_CONFIG can spell one file through symlinks.
		if !SameDir(envConfigPath(), oldPath) {
			warnForeign(oldPath, "WARNING: deprecated project config %s ignored: it belongs to %s, not to the current user or root\n",
				oldPath, describeUID(uid))
		}
		return nil
	}
	return fmt.Errorf(
		"found .coi.toml in project root. As of this version, project config must be placed in .coi/config.toml. " +
			"Please move your config: mkdir -p .coi && mv .coi.toml .coi/config.toml",
	)
}

// resolveRelativePath resolves a path relative to a base directory.
// Absolute paths and ~-prefixed paths are returned as-is (with ~ expanded).
func resolveRelativePath(baseDir, path string) string {
	if filepath.IsAbs(path) || strings.HasPrefix(path, "~") {
		return ExpandPath(path)
	}
	return filepath.Join(baseDir, path)
}
