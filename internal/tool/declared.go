package tool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
// container workspace path; PromptFilePlaceholder expands in [prompt] args
// to the container path of the file that holds the prompt.
const (
	SessionIDPlaceholder  = "{session_id}"
	WorkspacePlaceholder  = "{workspace}"
	PromptFilePlaceholder = "{prompt_file}"
)

// toolNameSafe is a declared tool name: it names a directory under
// ~/.coi/tools and the sessions-<name> directory.
var toolNameSafe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// argSafe is one launch argument: the command travels joined by spaces inside
// the tmux wrapper's single quotes, so no whitespace, quotes or $.
var argSafe = regexp.MustCompile(`^[A-Za-z0-9._:/@+=,{}-]+$`)

// shellPathSafe is one config_dir, config_files or memory_paths entry:
// toolConfigSeeded joins config_dir and config files into a `test -f` shell
// command and clearToolMemory joins config_dir and memory paths into an
// `rm -rf` one, so no whitespace, quotes, globs or $.
var shellPathSafe = regexp.MustCompile(`^[A-Za-z0-9._/@+,=:-]+$`)

// envNameSafe is an environment variable name.
var envNameSafe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Definition is a tool's tool.toml: one declared in
// ~/.coi/tools/<name>/ instead of Go code, or a built-in's embedded
// builtin/<name>/. Paths are relative: config_dir, skills_dir and the
// [[data_dirs]] paths to the home directory, the other files to config_dir.
type Definition struct {
	Name                 string                 `toml:"-"`                      // the directory name
	Binary               string                 `toml:"binary"`                 // executable to launch (required)
	LaunchArgs           []string               `toml:"launch_args"`            // arguments for a new session
	ResumeArgs           []string               `toml:"resume_args"`            // arguments to resume a known session ID
	ContinueArgs         []string               `toml:"continue_args"`          // arguments to resume without a session ID
	ConfigDir            string                 `toml:"config_dir"`             // config directory copied from the host
	ConfigFiles          []string               `toml:"config_files"`           // files in config_dir copied from the host
	AlwaysSetupConfig    bool                   `toml:"always_setup_config"`    // set up config_dir without a host copy
	SandboxSettingsFile  string                 `toml:"sandbox_settings_file"`  // JSON file sandbox_settings merge into
	SandboxSettings      map[string]interface{} `toml:"sandbox_settings"`       // settings that bypass the tool's prompts
	AutoContextFile      string                 `toml:"auto_context_file"`      // file the sandbox context is written to
	Env                  map[string]string      `toml:"env"`                    // container environment for the tool
	Session              DefinitionSession      `toml:"session"`                // how to find the tool's session ID
	Prompt               DefinitionPrompt       `toml:"prompt"`                 // how the tool takes an initial prompt
	SkillsDir            string                 `toml:"skills_dir"`             // skills directory, relative to the home directory
	MemoryPaths          []string               `toml:"memory_paths"`           // memory of earlier sessions in config_dir
	DataDirs             []DataDir              `toml:"data_dirs"`              // data dirs backed by per-workspace host dirs
	SessionExcludedFiles []string               `toml:"session_excluded_files"` // files in config_dir left out of a saved session
	SQLiteWALFiles       []string               `toml:"sqlite_wal_files"`       // SQLite DBs in WAL mode in config_dir
}

// DefinitionSession tells coi how to find the tool's own session ID in a
// saved config directory, for resume_args.
type DefinitionSession struct {
	// Files is a glob relative to the config directory; the newest match's
	// base name without its extension is the session ID.
	Files string `toml:"files"`
}

// DefinitionPrompt tells coi how to give the tool an initial prompt, for
// `coi tool spec --prompt-file` and `coi run --prompt`. The prompt reaches
// the tool as a file, on stdin or by its path in args, never as an argument:
// one argument holds at most 128 KiB.
type DefinitionPrompt struct {
	Args         []string `toml:"args"`          // appended to the command; {prompt_file} is the prompt file
	Stdin        bool     `toml:"stdin"`         // the prompt file goes on the tool's stdin
	HeadlessArgs []string `toml:"headless_args"` // appended for coi run --prompt, so the tool runs the prompt and exits
}

// declared reports whether the definition says how the prompt reaches the
// tool: on stdin or as {prompt_file} in args.
func (p DefinitionPrompt) declared() bool {
	if p.Stdin {
		return true
	}
	for _, arg := range p.Args {
		if strings.Contains(arg, PromptFilePlaceholder) {
			return true
		}
	}
	return false
}

// placeholderHomes names, for each placeholder, the keys that expand it.
var placeholderHomes = map[string][]string{
	SessionIDPlaceholder:  {"launch_args", "resume_args"},
	WorkspacePlaceholder:  {"[env] values"},
	PromptFilePlaceholder: {"[prompt] args"},
}

// validatePlaceholders refuses a placeholder in an args key that does not
// expand it: {session_id} expands in launch_args and resume_args,
// {workspace} in [env] values and {prompt_file} in [prompt] args.
func (d *Definition) validatePlaceholders() error {
	for _, arg := range d.Prompt.HeadlessArgs {
		if strings.Contains(arg, PromptFilePlaceholder) {
			return fmt.Errorf("[prompt] headless_args value %q: put %s in [prompt] args, which follow headless_args", arg, PromptFilePlaceholder)
		}
	}
	for key, args := range map[string][]string{
		"launch_args": d.LaunchArgs, "resume_args": d.ResumeArgs, "continue_args": d.ContinueArgs,
		"[prompt] args": d.Prompt.Args, "[prompt] headless_args": d.Prompt.HeadlessArgs,
	} {
		for _, arg := range args {
			for ph, homes := range placeholderHomes {
				if slices.Contains(homes, key) || !strings.Contains(arg, ph) {
					continue
				}
				return fmt.Errorf("%s value %q: %s expands only in %s", key, arg, ph, strings.Join(homes, " and "))
			}
		}
	}
	return nil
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
	if err := decodeDefinition(path, data, def); err != nil {
		return nil, err
	}
	if err := def.Validate(); err != nil {
		return nil, &config.ConfigError{Path: path, Err: err}
	}
	return def, nil
}

// decodeDefinition decodes the tool.toml data read from path into v, a
// *Definition or a struct embedding one. An unknown key is an error, so a
// typo never passes silently.
func decodeDefinition(path string, data []byte, v interface{}) error {
	md, err := toml.Decode(string(data), v)
	if err != nil {
		return &config.ConfigError{Path: path, Err: err}
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return &config.ConfigError{Path: path, Err: fmt.Errorf("unknown key %q", undecoded[0].String())}
	}
	return nil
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
		"[prompt] args": d.Prompt.Args, "[prompt] headless_args": d.Prompt.HeadlessArgs,
	} {
		for _, arg := range args {
			if !argSafe.MatchString(arg) {
				return fmt.Errorf("%s value %q must be letters, digits or ._:/@+=,{}- (no whitespace, quotes or $)", key, arg)
			}
		}
	}
	if err := d.validatePlaceholders(); err != nil {
		return err
	}
	if (len(d.Prompt.Args) > 0 || len(d.Prompt.HeadlessArgs) > 0) && !d.Prompt.declared() {
		return fmt.Errorf("[prompt] needs stdin = true or %s in args", PromptFilePlaceholder)
	}
	if d.ConfigDir == "" {
		if len(d.ConfigFiles) > 0 || d.SandboxSettingsFile != "" || d.AutoContextFile != "" || d.Session.Files != "" ||
			len(d.MemoryPaths) > 0 || len(d.SessionExcludedFiles) > 0 || len(d.SQLiteWALFiles) > 0 {
			return errors.New("config_files, sandbox_settings_file, auto_context_file, memory_paths, session_excluded_files, sqlite_wal_files and [session] files need config_dir")
		}
	} else if err := validateRelPath("config_dir", d.ConfigDir); err != nil {
		return err
	}
	for key, paths := range map[string][]string{
		"config_files": d.ConfigFiles, "memory_paths": d.MemoryPaths,
		"session_excluded_files": d.SessionExcludedFiles, "sqlite_wal_files": d.SQLiteWALFiles,
	} {
		for _, f := range paths {
			if err := validateRelPath(key, f); err != nil {
				return err
			}
		}
	}
	shellPaths := map[string][]string{
		"config_files": d.ConfigFiles, "memory_paths": d.MemoryPaths,
	}
	if d.ConfigDir != "" {
		shellPaths["config_dir"] = []string{d.ConfigDir}
	}
	for key, paths := range shellPaths {
		for _, p := range paths {
			if !shellPathSafe.MatchString(p) {
				return fmt.Errorf("%s value %q must be letters, digits or ._/@+,=:- (no whitespace, quotes, globs or $)", key, p)
			}
		}
	}
	if err := validateWALFiles(d.SQLiteWALFiles, d.ConfigFiles); err != nil {
		return err
	}
	if d.SkillsDir != "" {
		if err := validateRelPath("skills_dir", d.SkillsDir); err != nil {
			return err
		}
	}
	if err := validateDataDirs(d.DataDirs); err != nil {
		return err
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

// validateWALFiles checks that each sqlite_wal_files DB and its "<db>-wal"
// are in config_files: on resume coi removes the container's WAL only when
// it pushes the host's DB, and the DB's committed writes may still be in the
// host's WAL.
func validateWALFiles(dbs, configFiles []string) error {
	listed := make(map[string]bool, len(configFiles))
	for _, f := range configFiles {
		listed[filepath.Clean(f)] = true
	}
	for _, db := range dbs {
		if !listed[filepath.Clean(db)] || !listed[filepath.Clean(db)+"-wal"] {
			return fmt.Errorf("sqlite_wal_files %q must be in config_files together with %q", db, db+"-wal")
		}
	}
	return nil
}

// validateDataDirs checks the [[data_dirs]] of a declared tool: each name
// is unique and path-safe (it names the host dir and the Incus device), each
// path is inside the home directory and unique (Incus refuses two disk
// devices on one path). from_workspace and from_container move
// data that older coi versions left behind, so only built-in tools set them.
func validateDataDirs(dirs []DataDir) error {
	seen := make(map[string]bool, len(dirs))
	seenPath := make(map[string]bool, len(dirs))
	for _, dd := range dirs {
		if !toolNameSafe.MatchString(dd.Name) {
			return fmt.Errorf("data_dirs name %q must be lowercase letters, digits, _ or -", dd.Name)
		}
		if seen[dd.Name] {
			return fmt.Errorf("data_dirs name %q is used twice", dd.Name)
		}
		seen[dd.Name] = true
		if err := validateRelPath("data_dirs path", dd.HomeRelPath); err != nil {
			return err
		}
		p := filepath.Clean(dd.HomeRelPath)
		if seenPath[p] {
			return fmt.Errorf("data_dirs path %q is used twice", dd.HomeRelPath)
		}
		seenPath[p] = true
		if dd.FromWorkspace || dd.FromContainer {
			return errors.New("data_dirs from_workspace and from_container are for built-in tools only")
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
// ToolWithPrompt, ToolWithOptionalHeadlessPrompt, ToolWithConfigDirFiles,
// ToolWithContainerEnv, ToolWithAutoContextFile, ToolWithBinary,
// ToolWithSkillsDir, ToolWithMemoryPaths, ToolWithDataDirs,
// ToolWithSessionExcludes and ToolWithSQLiteWALFiles, so setup treats it like
// a built-in.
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
	return d.def.command(d.Binary(), sessionID, resume, resumeSessionID)
}

// BuildCommandLaunch implements ToolWithPrompt: the command with
// headless_args in print mode, then the prompt as [prompt] declares it. A
// tool without a declared prompt returns ErrPromptOutOfBand for a prompt, so
// `coi tool spec` hands the prompt file to the caller. No declared tool has a
// system prompt.
func (d *DeclaredTool) BuildCommandLaunch(spec LaunchSpec) ([]string, error) {
	if spec.SystemPromptFile != "" {
		return nil, NoSystemPromptError(d.Name())
	}
	p := d.def.Prompt
	if spec.PromptFile != "" && !p.declared() {
		return nil, ErrPromptOutOfBand
	}
	cmd := d.BuildCommand(spec.SessionID, spec.Resume, spec.ResumeSessionID)
	if spec.Print {
		cmd = append(cmd, p.HeadlessArgs...)
	}
	if spec.PromptFile == "" {
		return cmd, nil
	}
	for _, arg := range p.Args {
		cmd = append(cmd, strings.ReplaceAll(arg, PromptFilePlaceholder, spec.PromptFile))
	}
	if p.Stdin {
		cmd = append(cmd, "<"+spec.PromptFile)
	}
	return cmd, nil
}

// HasHeadlessPrompt implements ToolWithOptionalHeadlessPrompt: `coi run
// --prompt` can run the tool when its [prompt] declares the prompt and
// headless_args.
func (d *DeclaredTool) HasHeadlessPrompt() bool {
	return d.def.Prompt.declared() && len(d.def.Prompt.HeadlessArgs) > 0
}

// command returns binary with launch_args, or on resume with resume_args
// when resumeSessionID is known and continue_args otherwise.
func (d *Definition) command(binary, sessionID string, resume bool, resumeSessionID string) []string {
	args, id := d.LaunchArgs, sessionID
	if resume {
		args, id = d.ContinueArgs, ""
		if resumeSessionID != "" && len(d.ResumeArgs) > 0 {
			args, id = d.ResumeArgs, resumeSessionID
		}
	}
	cmd := []string{binary}
	for _, arg := range args {
		cmd = append(cmd, strings.ReplaceAll(arg, SessionIDPlaceholder, id))
	}
	return cmd
}

// DiscoverSessionID returns the base name, without extension, of the newest
// file matching [session] files in stateDir, or "" when none matches or the
// name is not a safe argument.
func (d *DeclaredTool) DiscoverSessionID(stateDir, _ string) string {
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
func (d *DeclaredTool) AutoContextFile() string { return d.def.autoContextPath() }

// autoContextPath returns config_dir/auto_context_file, relative to the home
// directory, or "" when auto_context_file is unset.
func (d *Definition) autoContextPath() string {
	if d.AutoContextFile == "" {
		return ""
	}
	return filepath.Join(d.ConfigDir, d.AutoContextFile)
}

// GetContainerEnv implements ToolWithContainerEnv: the definition's [env],
// with {workspace} expanded.
func (d *DeclaredTool) GetContainerEnv(workspacePath string) map[string]string {
	return d.def.containerEnv(workspacePath)
}

// containerEnv returns [env] with {workspace} expanded, or nil when empty.
func (d *Definition) containerEnv(workspacePath string) map[string]string {
	if len(d.Env) == 0 {
		return nil
	}
	env := make(map[string]string, len(d.Env))
	for k, v := range d.Env {
		env[k] = strings.ReplaceAll(v, WorkspacePlaceholder, workspacePath)
	}
	return env
}

// SkillsDir implements ToolWithSkillsDir: skills_dir, or "" for none.
func (d *DeclaredTool) SkillsDir() string { return d.def.SkillsDir }

// MemoryPaths implements ToolWithMemoryPaths.
func (d *DeclaredTool) MemoryPaths() []string { return d.def.MemoryPaths }

// DataDirs implements ToolWithDataDirs.
func (d *DeclaredTool) DataDirs() []DataDir { return d.def.DataDirs }

// SessionExcludedFiles implements ToolWithSessionExcludes.
func (d *DeclaredTool) SessionExcludedFiles() []string { return d.def.SessionExcludedFiles }

// SQLiteWALFiles implements ToolWithSQLiteWALFiles.
func (d *DeclaredTool) SQLiteWALFiles() []string { return d.def.SQLiteWALFiles }
