package tool

import (
	"path/filepath"
)

// OmpTool implements Tool for Oh My Pi (https://github.com/can1357/oh-my-pi)
type OmpTool struct {
	permissionMode  string
	contextFilePath string
	binary          string // [tool] binary override; empty means "omp"
}

// NewOmp creates a new omp tool instance
func NewOmp() Tool { return &OmpTool{} }

// Name returns "omp".
func (o *OmpTool) Name() string { return "omp" }

// Binary returns the executable to launch: the [tool] binary override if set,
// else "omp".
func (o *OmpTool) Binary() string {
	if o.binary != "" {
		return o.binary
	}
	return mustBuiltin("omp").Binary
}

// SetBinary implements ToolWithBinary: the executable to launch instead of
// "omp" ([tool] binary). An empty or unsafe value leaves the default.
func (o *OmpTool) SetBinary(path string) {
	if path != "" && ValidateBinary(path) == nil {
		o.binary = path
	}
}

// ConfigDirName returns the config directory for omp (~/.omp).
func (o *OmpTool) ConfigDirName() string { return mustBuiltin("omp").ConfigDir }

// SessionsDirName returns "sessions-omp".
func (o *OmpTool) SessionsDirName() string { return "sessions-omp" }

// BuildCommand builds the omp launch command from its definition.
func (o *OmpTool) BuildCommand(sessionID string, resume bool, resumeSessionID string) []string {
	return mustBuiltin("omp").command(o.Binary(), sessionID, resume, resumeSessionID)
}

// PreLaunch implements ToolWithPreLaunch. It links the sandbox context file to
// ~/.omp/agent/APPEND_SYSTEM.md, where omp reads its user-level append prompt.
func (o *OmpTool) PreLaunch() [][]string {
	if o.contextFilePath == "" {
		return nil
	}
	homeDir := filepath.Dir(o.contextFilePath)
	agentDir := filepath.Join(homeDir, ".omp", "agent")
	linkTarget := filepath.Join(agentDir, "APPEND_SYSTEM.md")

	return [][]string{
		{"mkdir", "-p", agentDir},
		{"ln", "-sf", o.contextFilePath, linkTarget},
	}
}

// DiscoverSessionID returns "" because omp resumes its last session itself
// via --continue.
func (o *OmpTool) DiscoverSessionID(stateDir, _ string) string { return "" }

// GetSandboxSettings returns an empty map; omp needs no settings injection.
// Context injection is handled via PreLaunch (symlinks APPEND_SYSTEM.md).
func (o *OmpTool) GetSandboxSettings() map[string]interface{} {
	return map[string]interface{}{}
}

// SetPermissionMode implements ToolWithPermissionMode. The mode is stored but
// currently has no effect on BuildCommand or GetSandboxSettings.
func (o *OmpTool) SetPermissionMode(mode string) {
	o.permissionMode = mode
}

// SetAutoContextPath implements ToolWithAutoContextPath. It stores the
// absolute path to the sandbox context file for PreLaunch to symlink;
// relative paths are ignored.
func (o *OmpTool) SetAutoContextPath(path string) {
	if !filepath.IsAbs(path) {
		return
	}
	o.contextFilePath = path
}

// EssentialConfigFiles implements ToolWithConfigDirFiles.
func (o *OmpTool) EssentialConfigFiles() []string {
	return mustBuiltin("omp").ConfigFiles
}

// SQLiteWALFiles implements ToolWithSQLiteWALFiles.
func (o *OmpTool) SQLiteWALFiles() []string { return mustBuiltin("omp").SQLiteWALFiles }

// ompSealedStoreQuery detects sealed credential rows: omp marks a
// credential encrypted at rest by setting its salt column
// (oh-my-pi v19.6.0 packages/ai/src/auth/sqlite-credential-store.ts:749).
const ompSealedStoreQuery = "SELECT 1 FROM auth_credentials WHERE salt IS NOT NULL LIMIT 1"

// SealedCredentialsProbe implements ToolWithSealedCredentials.
func (o *OmpTool) SealedCredentialsProbe() (db, query string) {
	return "agent/agent.db", ompSealedStoreQuery
}

// SealedCredentialsWarning implements ToolWithSealedCredentials. The master
// key lives only in the host's credential vault, so the fix is host-side:
// decrypt the store there, never move the key into the container.
func (o *OmpTool) SealedCredentialsWarning() string {
	return "Warning: omp's credentials in ~/.omp/agent/agent.db are encrypted with a key held only in the host's credential vault, so omp cannot use them in this container. On the host, set auth.encrypt: false in ~/.omp/agent/config.yml (or run omp once with OMP_AUTH_ENCRYPT=0); that start decrypts the store. Then start coi again."
}

// SandboxSettingsFileName implements ToolWithConfigDirFiles.
func (o *OmpTool) SandboxSettingsFileName() string { return mustBuiltin("omp").SandboxSettingsFile }

// StateConfigFileName implements ToolWithConfigDirFiles.
func (o *OmpTool) StateConfigFileName() string { return mustBundle("omp").StateFile }

// AlwaysSetupConfig implements ToolWithConfigDirFiles.
func (o *OmpTool) AlwaysSetupConfig() bool { return mustBuiltin("omp").AlwaysSetupConfig }

// SkillsDir implements ToolWithSkillsDir: omp's agents skill provider reads
// the shared ~/.agents/skills/<name>/SKILL.md.
func (o *OmpTool) SkillsDir() string { return mustBuiltin("omp").SkillsDir }

// GetContainerEnv implements ToolWithContainerEnv: the definition's [env].
func (o *OmpTool) GetContainerEnv(workspacePath string) map[string]string {
	return mustBuiltin("omp").containerEnv(workspacePath)
}
