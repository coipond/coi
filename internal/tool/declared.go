package tool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/coipond/coi/internal/config"
)

// DefinitionFileName is the file that declares a tool in
// ~/.coi/tools/<name>/.
const DefinitionFileName = "tool.toml"

// Placeholders a definition may use. SessionIDPlaceholder expands in
// launch_args to coi's session ID and in resume_args to the ID found by
// [session] files; WorkspacePlaceholder expands in env values to the
// container workspace path.
const (
	SessionIDPlaceholder = "{session_id}"
	WorkspacePlaceholder = "{workspace}"
)

// toolNameSafe is a declared tool name: it names a directory under
// ~/.coi/tools and the sessions-<name> directory.
var toolNameSafe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// argSafe is one launch argument: the command travels joined by spaces inside
// the tmux wrapper's single quotes, so no whitespace, quotes or $.
var argSafe = regexp.MustCompile(`^[A-Za-z0-9._:/@+=,{}-]+$`)

// envNameSafe is an environment variable name.
var envNameSafe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Definition is a tool declared in ~/.coi/tools/<name>/tool.toml instead of
// Go code. Paths are relative: config_dir to the home directory, the other
// files to config_dir.
type Definition struct {
	Name                string                 `toml:"-"`                     // the directory name
	Binary              string                 `toml:"binary"`                // executable to launch (required)
	LaunchArgs          []string               `toml:"launch_args"`           // arguments for a new session
	ResumeArgs          []string               `toml:"resume_args"`           // arguments to resume a known session ID
	ContinueArgs        []string               `toml:"continue_args"`         // arguments to resume without a session ID
	ConfigDir           string                 `toml:"config_dir"`            // config directory copied from the host
	ConfigFiles         []string               `toml:"config_files"`          // files in config_dir copied from the host
	AlwaysSetupConfig   bool                   `toml:"always_setup_config"`   // set up config_dir without a host copy
	SandboxSettingsFile string                 `toml:"sandbox_settings_file"` // JSON file sandbox_settings merge into
	SandboxSettings     map[string]interface{} `toml:"sandbox_settings"`      // settings that bypass the tool's prompts
	AutoContextFile     string                 `toml:"auto_context_file"`     // file the sandbox context is written to
	Env                 map[string]string      `toml:"env"`                   // container environment for the tool
	Session             DefinitionSession      `toml:"session"`               // how to find the tool's session ID
}

// DefinitionSession tells coi how to find the tool's own session ID in a
// saved config directory, for resume_args.
type DefinitionSession struct {
	// Files is a glob relative to the config directory; the newest match's
	// base name without its extension is the session ID.
	Files string `toml:"files"`
}

// toolsDir returns ~/.coi/tools, where declared tools live.
func toolsDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".coi", "tools"), nil
}

// loadDeclared reads the definition of the tool name. It returns
// os.ErrNotExist when no definition exists, and a *config.ConfigError when the
// definition is invalid.
func loadDeclared(name string) (*Definition, error) {
	if !toolNameSafe.MatchString(name) {
		return nil, os.ErrNotExist
	}
	dir, err := toolsDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name, DefinitionFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	def := &Definition{Name: name}
	md, err := toml.Decode(string(data), def)
	if err != nil {
		return nil, &config.ConfigError{Path: path, Err: err}
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, &config.ConfigError{Path: path, Err: fmt.Errorf("unknown key %q", undecoded[0].String())}
	}
	if err := def.Validate(); err != nil {
		return nil, &config.ConfigError{Path: path, Err: err}
	}
	return def, nil
}

// Validate checks that the definition can be launched safely.
func (d *Definition) Validate() error {
	if d.Binary == "" {
		return errors.New("binary is required")
	}
	if err := ValidateBinary(d.Binary); err != nil {
		return err
	}
	for key, args := range map[string][]string{
		"launch_args": d.LaunchArgs, "resume_args": d.ResumeArgs, "continue_args": d.ContinueArgs,
	} {
		for _, arg := range args {
			if !argSafe.MatchString(arg) {
				return fmt.Errorf("%s value %q must be letters, digits or ._:/@+=,{}- (no whitespace, quotes or $)", key, arg)
			}
		}
	}
	if d.ConfigDir == "" {
		if len(d.ConfigFiles) > 0 || d.SandboxSettingsFile != "" || d.AutoContextFile != "" || d.Session.Files != "" {
			return errors.New("config_files, sandbox_settings_file, auto_context_file and [session] files need config_dir")
		}
	} else if err := validateRelPath("config_dir", d.ConfigDir); err != nil {
		return err
	}
	for _, f := range d.ConfigFiles {
		if err := validateRelPath("config_files", f); err != nil {
			return err
		}
	}
	if d.SandboxSettingsFile != "" {
		if err := validateRelPath("sandbox_settings_file", d.SandboxSettingsFile); err != nil {
			return err
		}
	} else if len(d.SandboxSettings) > 0 {
		return errors.New("sandbox_settings needs sandbox_settings_file")
	}
	if d.AutoContextFile != "" {
		if err := validateRelPath("auto_context_file", d.AutoContextFile); err != nil {
			return err
		}
	}
	if d.Session.Files != "" {
		if err := validateRelPath("[session] files", d.Session.Files); err != nil {
			return err
		}
		if _, err := filepath.Match(d.Session.Files, ""); err != nil {
			return fmt.Errorf("[session] files %q: %w", d.Session.Files, err)
		}
	}
	for name := range d.Env {
		if !envNameSafe.MatchString(name) {
			return fmt.Errorf("env name %q is not a valid variable name", name)
		}
	}
	return nil
}

// validateRelPath rejects a path that is empty, absolute, the base directory
// itself or outside it. A config_dir of "." would make session save pull and
// restore the whole home directory.
func validateRelPath(key, p string) error {
	clean := filepath.Clean(p)
	if p == "" || filepath.IsAbs(p) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("%s %q must be a relative path inside its directory", key, p)
	}
	return nil
}

// DeclaredTool implements Tool for a Definition. It also implements
// ToolWithConfigDirFiles, ToolWithContainerEnv, ToolWithAutoContextFile and
// ToolWithBinary, so setup treats it like a built-in.
type DeclaredTool struct {
	def    *Definition
	binary string // [tool] binary override; empty means def.Binary
}

// NewDeclared returns the tool for def.
func NewDeclared(def *Definition) *DeclaredTool {
	return &DeclaredTool{def: def}
}

// Name returns the definition's directory name.
func (d *DeclaredTool) Name() string { return d.def.Name }

// Binary returns the [tool] binary override if set, else the definition's.
func (d *DeclaredTool) Binary() string {
	if d.binary != "" {
		return d.binary
	}
	return d.def.Binary
}

// SetBinary implements ToolWithBinary. An empty or unsafe value leaves the
// definition's binary.
func (d *DeclaredTool) SetBinary(path string) {
	if path != "" && ValidateBinary(path) == nil {
		d.binary = path
	}
}

// ConfigDirName returns the definition's config_dir.
func (d *DeclaredTool) ConfigDirName() string { return d.def.ConfigDir }

// SessionsDirName returns "sessions-<name>".
func (d *DeclaredTool) SessionsDirName() string { return "sessions-" + d.def.Name }

// BuildCommand returns the binary with launch_args, or on resume with
// resume_args when resumeSessionID is known and continue_args otherwise.
func (d *DeclaredTool) BuildCommand(sessionID string, resume bool, resumeSessionID string) []string {
	args, id := d.def.LaunchArgs, sessionID
	if resume {
		args, id = d.def.ContinueArgs, ""
		if resumeSessionID != "" && len(d.def.ResumeArgs) > 0 {
			args, id = d.def.ResumeArgs, resumeSessionID
		}
	}
	cmd := []string{d.Binary()}
	for _, arg := range args {
		cmd = append(cmd, strings.ReplaceAll(arg, SessionIDPlaceholder, id))
	}
	return cmd
}

// DiscoverSessionID returns the base name, without extension, of the newest
// file matching [session] files in stateDir, or "" when none matches or the
// name is not a safe argument.
func (d *DeclaredTool) DiscoverSessionID(stateDir string) string {
	if d.def.Session.Files == "" {
		return ""
	}
	matches, err := filepath.Glob(filepath.Join(stateDir, d.def.Session.Files))
	if err != nil {
		return ""
	}
	var newest string
	var newestInfo os.FileInfo
	for _, m := range matches {
		info, err := os.Stat(m)
		if err != nil || info.IsDir() {
			continue
		}
		if newestInfo == nil || info.ModTime().After(newestInfo.ModTime()) {
			newest, newestInfo = m, info
		}
	}
	id := strings.TrimSuffix(filepath.Base(newest), filepath.Ext(newest))
	if newest == "" || !argSafe.MatchString(id) {
		return ""
	}
	return id
}

// GetSandboxSettings returns the definition's [sandbox_settings].
func (d *DeclaredTool) GetSandboxSettings() map[string]interface{} {
	if d.def.SandboxSettings == nil {
		return map[string]interface{}{}
	}
	return d.def.SandboxSettings
}

// EssentialConfigFiles implements ToolWithConfigDirFiles.
func (d *DeclaredTool) EssentialConfigFiles() []string { return d.def.ConfigFiles }

// SandboxSettingsFileName implements ToolWithConfigDirFiles.
func (d *DeclaredTool) SandboxSettingsFileName() string { return d.def.SandboxSettingsFile }

// StateConfigFileName implements ToolWithConfigDirFiles: a declared tool has
// no sibling state file.
func (d *DeclaredTool) StateConfigFileName() string { return "" }

// AlwaysSetupConfig implements ToolWithConfigDirFiles.
func (d *DeclaredTool) AlwaysSetupConfig() bool { return d.def.AlwaysSetupConfig }

// AutoContextFile implements ToolWithAutoContextFile: the sandbox context is
// written to config_dir/auto_context_file, or nowhere when unset.
func (d *DeclaredTool) AutoContextFile() string {
	if d.def.AutoContextFile == "" {
		return ""
	}
	return filepath.Join(d.def.ConfigDir, d.def.AutoContextFile)
}

// GetContainerEnv implements ToolWithContainerEnv: the definition's [env],
// with {workspace} expanded.
func (d *DeclaredTool) GetContainerEnv(workspacePath string) map[string]string {
	if len(d.def.Env) == 0 {
		return nil
	}
	env := make(map[string]string, len(d.def.Env))
	for k, v := range d.def.Env {
		env[k] = strings.ReplaceAll(v, WorkspacePlaceholder, workspacePath)
	}
	return env
}
