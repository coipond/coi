package config

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/BurntSushi/toml"

	"github.com/coipond/coi/internal/tool/credentials"
)

// GetDefaultConfig returns the default configuration by parsing the embedded default config TOML.
func GetDefaultConfig() *Config {
	cfg := &Config{}
	if _, err := toml.Decode(string(EmbeddedDefaultConfig), cfg); err != nil {
		// Fatal: embedded config is broken — programming error
		panic(fmt.Sprintf("failed to parse embedded default config: %v", err))
	}

	// Expand ~ in all path fields
	expandConfigPaths(cfg)

	// Initialize runtime-only fields
	cfg.Profiles = make(map[string]ProfileConfig)

	// Ensure empty slices are initialized (TOML doesn't set them)
	if cfg.Security.AdditionalProtectedPaths == nil {
		cfg.Security.AdditionalProtectedPaths = []string{}
	}
	if cfg.Mounts.Default == nil {
		cfg.Mounts.Default = []MountEntry{}
	}

	return cfg
}

// expandConfigPaths expands ~ in all path fields of the config.
// Called once at the end of Merge and ApplyProfile so that path-merging
// helpers can work with raw (unexpanded) strings.
func expandConfigPaths(cfg *Config) {
	cfg.Paths.SessionsDir = ExpandPath(cfg.Paths.SessionsDir)
	cfg.Paths.StorageDir = ExpandPath(cfg.Paths.StorageDir)
	cfg.Paths.LogsDir = ExpandPath(cfg.Paths.LogsDir)
	cfg.Tool.ContextFile = ExpandPath(cfg.Tool.ContextFile)
	cfg.Tool.ContextJSONFile = ExpandPath(cfg.Tool.ContextJSONFile)
	for i, p := range cfg.Tool.Skills {
		cfg.Tool.Skills[i] = ExpandPath(p)
	}
	cfg.Detection.GTFOBinsDir = ExpandPath(cfg.Detection.GTFOBinsDir)
	cfg.Detection.SigmaDir = ExpandPath(cfg.Detection.SigmaDir)
}

// cloneSlice returns a shallow copy of a slice (nil-safe).
func cloneSlice[S ~[]E, E any](in S) S {
	if in == nil {
		return nil
	}
	out := make(S, len(in))
	copy(out, in)
	return out
}

// cloneMap returns a shallow copy of a map (nil-safe).
func cloneMap[M ~map[K]V, K comparable, V any](in M) M {
	if in == nil {
		return nil
	}
	out := make(M, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// builtinProfiles are the profiles coi provides itself, by name. Load injects
// each one; a profile of that name in a trusted location replaces it, and one
// in the project fails the load.
var builtinProfiles = map[string]func(*Config) ProfileConfig{
	"default":  synthesizeDefaultProfile,
	"hardened": func(*Config) ProfileConfig { return synthesizeHardenedProfile() },
}

// IsBuiltinProfile reports whether coi provides a profile of this name itself,
// also when a trusted profile of that name replaces it.
func IsBuiltinProfile(name string) bool {
	_, ok := builtinProfiles[name]
	return ok
}

// synthesizeDefaultProfile creates a ProfileConfig from the loaded Config,
// representing the "default" built-in profile.
// All struct fields are copied by value (not aliased) so that applying
// or merging the default profile cannot mutate the original Config.
func synthesizeDefaultProfile(cfg *Config) ProfileConfig {
	limits := cfg.Limits
	tool := cfg.Tool
	shell := cfg.Shell
	network := cfg.Network
	network.AllowedDomains = cloneSlice(cfg.Network.AllowedDomains)
	network.DNSServers = cloneSlice(cfg.Network.DNSServers)
	network.AllowedPorts = cloneSlice(cfg.Network.AllowedPorts)
	network.PendingDomains = mergePendingDomains(nil, cfg.Network.PendingDomains)
	paths := cfg.Paths
	incus := cfg.Incus
	git := cfg.Git
	git.StripAttributionPatterns = cloneSlice(cfg.Git.StripAttributionPatterns)
	// ProtectedBranches is a *[]string: copy the pointer to a freshly cloned slice
	// so the synthesized profile never shares backing storage with the original
	// (nil stays nil, preserving the "use default" tri-state).
	if cfg.Git.ProtectedBranches != nil {
		pb := cloneSlice(*cfg.Git.ProtectedBranches)
		git.ProtectedBranches = &pb
	}
	ssh := cfg.SSH
	security := cfg.Security
	security.ProtectedPaths = cloneSlice(cfg.Security.ProtectedPaths)
	security.AdditionalProtectedPaths = cloneSlice(cfg.Security.AdditionalProtectedPaths)
	security.WritablePaths = cloneSlice(cfg.Security.WritablePaths)
	security.SecretPaths = cloneSlice(cfg.Security.SecretPaths)
	monitoring := cfg.Monitoring
	if cfg.Monitoring.CanaryPaths != nil {
		cp := cloneSlice(*cfg.Monitoring.CanaryPaths)
		monitoring.CanaryPaths = &cp
	}
	timezone := cfg.Timezone
	clean := cfg.Clean
	exec := cfg.Exec

	container := cfg.Container
	container.Build.Commands = cloneSlice(cfg.Container.Build.Commands)
	container.Build.Agents = cloneSlice(cfg.Container.Build.Agents)

	p := ProfileConfig{
		Container:   container,
		Environment: cloneMap(cfg.Defaults.Environment),
		EnvCommands: cloneMap(cfg.Defaults.EnvCommands),
		ForwardEnv:  cloneSlice(cfg.Defaults.ForwardEnv),
		Limits:      &limits,
		Tool:        &tool,
		Shell:       &shell,
		Network:     &network,
		Mounts:      cloneSlice(cfg.Mounts.Default),
		Sockets:     cloneSlice(cfg.Sockets),
		Ports:       clonePortsConfig(&cfg.Ports),
		Credentials: cloneSlice(cfg.Credentials),
		Paths:       &paths,
		Incus:       &incus,
		Git:         &git,
		SSH:         &ssh,
		Security:    &security,
		Monitoring:  &monitoring,
		Timezone:    &timezone,
		Clean:       &clean,
		Exec:        &exec,
		Source:      "(built-in)",
		Trusted:     true,

		mountsFromConfig:  true,
		networkFromConfig: true,
		// The copy predates a workspace overlay: ReapplyProfileMonitoring skips it.
		monitoringLayers: []monitoringLayer{{cfg: &monitoring, runtime: &limits.Runtime, source: "(built-in)", fromConfig: true}},
	}
	return p
}

// synthesizeHardenedProfile returns the built-in "hardened" profile: a hardened
// preset for opening untrusted / freshly-cloned repositories. It bundles Coi's
// strongest controls (no in-shell policing) so `coi shell --profile hardened`
// is a one-flag, maximally-safe way to inspect code you don't trust.
//
// Unlike the "default" profile this is a FIXED baseline, not a clone of the
// user's resolved config: it sets only the hardened overrides and lets every
// other field fall through. A same-named profile in a trusted location
// replaces it; one in the project fails the load.
//
// Limitation: profile merges are additive for slice fields, so it cannot
// *subtract* a globally-configured forward_env, nor force protections back on if
// the user globally set disable_protection=true. It hardens network egress,
// secrets, immutability, ephemerality, SSH-agent forwarding, sudo, and
// monitoring.
func synthesizeHardenedProfile() ProfileConfig {
	t, f := true, false
	return ProfileConfig{
		Source:             "(built-in)",
		Trusted:            true,
		addsToolAPIDomains: true,
		// Ephemeral: nothing from a risky session persists. Docker/nesting is
		// left off by reduce_kernel_surface below (the single hardening switch),
		// so no explicit docker flag is needed here — and omitting it lets an
		// explicit user `docker = true` surface the override warning rather than
		// being silently masked.
		Container: ContainerConfig{Persistent: &f},
		// No exfil path: only the allowlisted hosts are reachable, all DNS
		// egress is blocked, and LAN + cloud metadata endpoints stay blocked.
		Network: &NetworkConfig{
			Mode:                    NetworkModeAllowlist,
			AllowedDomains:          cloneSlice(HardenedProfileAllowedDomains),
			BlockPrivateNetworks:    &t,
			BlockMetadataEndpoint:   &t,
			AllowLocalNetworkAccess: &f,
		},
		// Never forward the host SSH agent into an untrusted repo's container
		// (overrides a global forward_agent = true).
		SSH: &SSHConfig{ForwardAgent: &f},
		// Host-side immutability on; mask common secret files (union-merged with
		// any the user already configured). protected_paths defaults already cover
		// .claude/settings*.json, .git/hooks, .coi, etc.
		Security: &SecurityConfig{
			HostImmutable: &t,
			SecretPaths:   cloneSlice(HardenedProfileSecretPaths),
			// Shrink the shared-kernel attack surface: no nesting, and the
			// syscall families behind most recent kernel escape chains denied.
			ReduceKernelSurface: &t,
			// No sudo for the code user: an apt hook runs as root, so even a
			// narrowed rule would still hand out root.
			PasswordlessSudo: &f,
		},
		// Catch in-container exfil / reverse-shell attempts and auto-respond.
		Monitoring: &MonitoringConfig{
			Enabled:            &t,
			AutoPauseOnHigh:    &t,
			AutoKillOnCritical: &t,
			CanaryFiles:        &t,
			NFT:                NFTMonitoringConfig{Enabled: &t},
		},
		// Bound the session: the Trail of Bits agent-escape report's chains
		// took 12+ hours of autonomous persistence — a hardened session for an
		// untrusted repo should not run unattended for that long. auto_stop
		// defaults to true, so this alone arms the shutdown timer; users who
		// need longer can override max_duration in their own config/profile.
		Limits: &LimitsConfig{Runtime: RuntimeLimits{MaxDuration: "4h"}},
	}
}

// ToolAPIDomains returns the api_domains of the named tool's catalog bundle
// (none for an unknown tool).
func ToolAPIDomains(toolName string) []string {
	if b, ok := credentials.Lookup(toolName); ok {
		return b.APIDomains
	}
	return nil
}

// projectCoiDir returns the project config location: <cwd>/.coi.
func projectCoiDir() string {
	workDir, err := os.Getwd()
	if err != nil {
		workDir = "."
	}
	return filepath.Join(workDir, ".coi")
}

// GetConfigPaths returns the list of config file paths to check (in order).
// Coi looks for configuration in two places:
//  1. ~/.coi/config.toml        (user, co-located with sessions/storage/logs)
//  2. ./.coi/config.toml        (current project)
//
// Without $HOME the user config is config.toml in the per-user runtime
// directory (UserDir); it is left out when that directory is unusable.
// If COI_CONFIG environment variable is set, it is added as highest priority.
// A file named twice is listed once, at its highest-priority position.
// A project .coi owned by neither the current user nor root is left out
// (foreignProjectDir); this function prints nothing.
func GetConfigPaths() []string {
	var paths []string
	if userDir, err := UserDir(); err == nil {
		paths = append(paths, filepath.Join(userDir, "config.toml")) // User config
	}
	projectDir := projectCoiDir()
	if _, foreign := foreignProjectDir(projectDir); !foreign {
		paths = append(paths, filepath.Join(projectDir, "config.toml")) // Project config
	}

	// COI_CONFIG environment variable has highest priority
	if envConfig := envConfigPath(); envConfig != "" {
		paths = append(paths, envConfig)
	}

	return uniquePaths(paths)
}

// GetProfileParentDirs returns directories to scan for the "profiles/"
// subdirectory. Profiles found under any of these locations are merged into
// a single namespace; the loader rejects duplicate profile names across
// locations so it is always unambiguous which profile is in use.
//
// Scanned locations:
//  1. ~/.coi                    (user home; co-located with sessions/storage/logs)
//  2. ./.coi                    (current project)
//  3. dirname($COI_CONFIG)      (if COI_CONFIG is set)
//
// Without $HOME the first is the per-user runtime directory (UserDir); it is
// left out when that directory is unusable.
// A directory named twice is listed once, at its last position.
// A project .coi owned by neither the current user nor root is left out
// (foreignProjectDir); this function prints nothing.
func GetProfileParentDirs() []string {
	var dirs []string
	if userDir, err := UserDir(); err == nil {
		dirs = append(dirs, userDir) // 1. User home
	}
	projectDir := projectCoiDir()
	if _, foreign := foreignProjectDir(projectDir); !foreign {
		dirs = append(dirs, projectDir) // 2. Project
	}

	// COI_CONFIG environment variable: scan its parent dir for profiles too
	if envConfig := envConfigPath(); envConfig != "" {
		dirs = append(dirs, filepath.Dir(envConfig))
	}

	return uniquePaths(dirs)
}

// foreignProjectDir reports whether path, a project config location (the .coi
// directory or the deprecated .coi.toml file), belongs to a user other than
// the current one or root, and returns that owner's uid for the warning. A
// missing path is not foreign. When path is a symlink the owners of the entry
// and of the target both count; for a dangling symlink only the link's own
// owner counts.
func foreignProjectDir(path string) (int, bool) {
	info, err := os.Lstat(path) //nolint:gosec // G703: cwd + fixed ".coi" or ".coi.toml" suffix
	if err != nil {
		return 0, false
	}
	infos := []os.FileInfo{info}
	if info.Mode()&os.ModeSymlink != 0 {
		if target, err := os.Stat(path); err == nil { //nolint:gosec // G703: same path
			infos = append(infos, target)
		}
	}
	for _, fi := range infos {
		uid, ok := fileOwnerUID(fi)
		if !ok {
			continue
		}
		if uid != currentUID() && uid != 0 {
			return uid, true
		}
	}
	return 0, false
}

// IsForeignProjectDir reports whether dir, a project's .coi location, is
// owned by neither the current user nor root and must not be read.
func IsForeignProjectDir(dir string) bool {
	_, foreign := foreignProjectDir(dir)
	return foreign
}

// envConfigInDir reports whether $COI_CONFIG points at a file inside dir.
// The directories are compared as files: a symlinked cwd and a $COI_CONFIG
// naming the file by its real path spell one directory two ways.
func envConfigInDir(dir string) bool {
	env := envConfigPath()
	return env != "" && SameDir(filepath.Dir(env), dir)
}

// describeUID names a uid for the user: "<name> (uid N)", or "uid N" when no
// name resolves for it.
func describeUID(uid int) string {
	s := strconv.Itoa(uid)
	if u, err := user.LookupId(s); err == nil {
		return u.Username + " (uid " + s + ")"
	}
	return "uid " + s
}

// envConfigPath returns $COI_CONFIG as a clean absolute path (relative to the
// working directory), or "" when it is unset.
func envConfigPath() string {
	envConfig := os.Getenv("COI_CONFIG")
	if envConfig == "" {
		return ""
	}
	if abs, err := filepath.Abs(envConfig); err == nil {
		return abs
	}
	return filepath.Clean(envConfig)
}

// uniquePaths drops repeated clean paths, keeping each at its last position.
func uniquePaths(paths []string) []string {
	unique := make([]string, 0, len(paths))
	for i, path := range paths {
		if !slices.Contains(paths[i+1:], path) {
			unique = append(unique, path)
		}
	}
	return unique
}

// ptrBool returns a pointer to a bool value
func ptrBool(b bool) *bool {
	return &b
}

// BoolVal safely dereferences a *bool, returning false if nil
func BoolVal(p *bool) bool {
	if p == nil {
		return false
	}
	return *p
}

// IntVal dereferences a *int config pointer, returning 0 if nil.
func IntVal(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// StringVal dereferences a *string config pointer, returning "" if nil.
func StringVal(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// ExpandPath expands ~ in paths to home directory
func ExpandPath(path string) string {
	if len(path) == 0 {
		return path
	}
	if path[0] == '~' {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return path // Return path as-is if home dir cannot be determined
		}
		if len(path) == 1 {
			return homeDir
		}
		return filepath.Join(homeDir, path[1:])
	}
	return path
}
