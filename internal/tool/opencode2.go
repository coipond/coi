package tool

// Opencode2Tool implements Tool for OpenCode v2, installed next to v1 as
// "opencode2". It launches like opencode (same --continue/--session/run
// flags, plus --standalone) and reuses its config dir and container env;
// only the name, binary, launch flags, sessions dir, session lookup
// (opencode2 has none, so a resume uses --continue), data dirs (its own, plus
// a plan dir), config files and files kept out of a saved session differ.
type Opencode2Tool struct {
	OpencodeTool
}

// NewOpencode2 creates a new opencode2 tool instance
func NewOpencode2() Tool {
	return &Opencode2Tool{OpencodeTool{binary: mustBuiltin("opencode2").Binary}}
}

// Name returns "opencode2".
func (c *Opencode2Tool) Name() string { return "opencode2" }

// SessionsDirName returns "sessions-opencode2".
func (c *Opencode2Tool) SessionsDirName() string { return "sessions-opencode2" }

// BuildCommand builds the opencode2 launch command: opencode's, plus the v2
// flags (see v2Flags).
func (c *Opencode2Tool) BuildCommand(sessionID string, resume bool, resumeSessionID string) []string {
	return insertFlags(c.OpencodeTool.BuildCommand(sessionID, resume, resumeSessionID), 1, c.v2Flags())
}

// BuildHeadlessCommand implements ToolWithHeadlessPrompt: opencode's
// `run` command, plus the v2 flags (see v2Flags) after `run`: v2 before
// 2.2.0 (2.1.0 is build.sh's fallback) rejects --standalone before the
// subcommand.
func (c *Opencode2Tool) BuildHeadlessCommand(spec LaunchSpec) ([]string, error) {
	cmd, err := c.OpencodeTool.BuildHeadlessCommand(spec)
	if err != nil {
		return nil, err
	}
	return insertFlags(cmd, 2, c.v2Flags()), nil
}

// v2Flags returns the flags opencode2 adds to opencode's command.
// --standalone: without it the v2 TUI is a client of a detached
// `opencode serve --service` that outlives it, keeps the DB open and writes
// service.json (with its password); --standalone runs a private server that
// exits with the TUI. --auto comes from opencode's command (bypass mode
// only); in v2 it also beats a V2 `permissions` ask rule, which cannot go in
// opencode.json: OpenCode v1 reads the same file and rejects that key.
func (c *Opencode2Tool) v2Flags() []string {
	return []string{"--standalone"}
}

// insertFlags inserts flags into cmd at index at.
func insertFlags(cmd []string, at int, flags []string) []string {
	return append(append(append([]string{}, cmd[:at]...), flags...), cmd[at:]...)
}

// SessionExcludedFiles implements ToolWithSessionExcludes.
func (c *Opencode2Tool) SessionExcludedFiles() []string {
	return mustBuiltin("opencode2").SessionExcludedFiles
}

// SessionDiscoveryCommand returns nil: OpenCode v2 keeps sessions in
// session_v2, which the inherited v1 query does not read, so opencode2 resumes
// with --continue.
func (c *Opencode2Tool) SessionDiscoveryCommand(string) []string { return nil }

// DataDirs implements ToolWithDataDirs.
func (c *Opencode2Tool) DataDirs() []DataDir { return mustBuiltin("opencode2").DataDirs }

// ConfigDirName returns opencode2's config dir, shared with opencode.
func (c *Opencode2Tool) ConfigDirName() string { return mustBuiltin("opencode2").ConfigDir }

// EssentialConfigFiles implements ToolWithConfigDirFiles.
func (c *Opencode2Tool) EssentialConfigFiles() []string {
	return mustBuiltin("opencode2").ConfigFiles
}

// SandboxSettingsFileName implements ToolWithConfigDirFiles.
func (c *Opencode2Tool) SandboxSettingsFileName() string {
	return mustBuiltin("opencode2").SandboxSettingsFile
}

// StateConfigFileName implements ToolWithConfigDirFiles.
func (c *Opencode2Tool) StateConfigFileName() string { return mustBundle("opencode2").StateFile }

// AlwaysSetupConfig implements ToolWithConfigDirFiles.
func (c *Opencode2Tool) AlwaysSetupConfig() bool { return mustBuiltin("opencode2").AlwaysSetupConfig }

// SkillsDir implements ToolWithSkillsDir: OpenCode v2 keeps v1's global
// skills dir, ~/.config/opencode/skills/<name>/SKILL.md.
func (c *Opencode2Tool) SkillsDir() string { return mustBuiltin("opencode2").SkillsDir }
