package tool

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
)

// writeDefinition writes ~/.coi/tools/<name>/tool.toml under a fresh HOME.
func writeDefinition(t *testing.T, name, content string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	addDefinition(t, name, content)
}

// addDefinition writes ~/.coi/tools/<name>/tool.toml under the current HOME.
func addDefinition(t *testing.T, name, content string) {
	t.Helper()
	dir := filepath.Join(os.Getenv("HOME"), ".coi", "tools", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, DefinitionFileName), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const aiderDefinition = `
binary = "aider"
launch_args = ["--yes-always", "--session={session_id}"]
resume_args = ["--restore-chat-history", "--chat={session_id}"]
continue_args = ["--restore-chat-history"]
config_dir = ".aider"
config_files = ["conf.yml", "keys/oauth.json"]
always_setup_config = true
sandbox_settings_file = "settings.json"
auto_context_file = "CONVENTIONS.md"

[sandbox_settings]
auto_commits = false

[env]
AIDER_HISTORY_DIR = "{workspace}/.aider-history"

[session]
files = "history/*.md"
`

// Get loads a declared tool with every interface setup uses.
func TestGet_DeclaredTool(t *testing.T) {
	writeDefinition(t, "aider", aiderDefinition)

	got, err := Get("aider")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Name() != "aider" || got.Binary() != "aider" {
		t.Errorf("Name/Binary = %q/%q, want aider/aider", got.Name(), got.Binary())
	}
	if got.ConfigDirName() != ".aider" || got.SessionsDirName() != "sessions-aider" {
		t.Errorf("ConfigDirName/SessionsDirName = %q/%q", got.ConfigDirName(), got.SessionsDirName())
	}
	if !reflect.DeepEqual(got.GetSandboxSettings(), map[string]interface{}{"auto_commits": false}) {
		t.Errorf("GetSandboxSettings = %v", got.GetSandboxSettings())
	}

	tcf, ok := got.(ToolWithConfigDirFiles)
	if !ok {
		t.Fatal("declared tool must implement ToolWithConfigDirFiles")
	}
	if !reflect.DeepEqual(tcf.EssentialConfigFiles(), []string{"conf.yml", "keys/oauth.json"}) ||
		tcf.SandboxSettingsFileName() != "settings.json" || tcf.StateConfigFileName() != "" || !tcf.AlwaysSetupConfig() {
		t.Errorf("config dir files = %v %q %q %v", tcf.EssentialConfigFiles(), tcf.SandboxSettingsFileName(),
			tcf.StateConfigFileName(), tcf.AlwaysSetupConfig())
	}

	acf, ok := got.(ToolWithAutoContextFile)
	if !ok || acf.AutoContextFile() != ".aider/CONVENTIONS.md" {
		t.Errorf("AutoContextFile = %v %q, want .aider/CONVENTIONS.md", ok, acf.AutoContextFile())
	}

	env, ok := got.(ToolWithContainerEnv)
	if !ok {
		t.Fatal("declared tool must implement ToolWithContainerEnv")
	}
	if !reflect.DeepEqual(env.GetContainerEnv("/workspace"), map[string]string{"AIDER_HISTORY_DIR": "/workspace/.aider-history"}) {
		t.Errorf("GetContainerEnv = %v", env.GetContainerEnv("/workspace"))
	}

	if twb, ok := got.(ToolWithBinary); !ok {
		t.Error("declared tool must implement ToolWithBinary")
	} else {
		twb.SetBinary("/opt/aider/bin/aider")
		if got.Binary() != "/opt/aider/bin/aider" {
			t.Errorf("Binary after SetBinary = %q", got.Binary())
		}
	}
}

// The keys for skills, memory, data dirs, session excludes and SQLite WAL
// files reach the interfaces setup uses.
func TestGet_DeclaredToolDataKeys(t *testing.T) {
	writeDefinition(t, "aider", `
binary = "aider"
config_dir = ".aider"
skills_dir = ".aider/skills"
memory_paths = ["history", "memory.md"]
session_excluded_files = ["token.lock"]
config_files = ["./cache.db", "cache.db-wal"]
sqlite_wal_files = ["cache.db"]

[[data_dirs]]
name = "share"
path = ".local/share/aider"
`)
	got, err := Get("aider")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if sd, ok := got.(ToolWithSkillsDir); !ok || sd.SkillsDir() != ".aider/skills" {
		t.Errorf("SkillsDir = %v %v", ok, sd)
	}
	if mp, ok := got.(ToolWithMemoryPaths); !ok || !reflect.DeepEqual(mp.MemoryPaths(), []string{"history", "memory.md"}) {
		t.Errorf("MemoryPaths = %v %v", ok, mp)
	}
	if se, ok := got.(ToolWithSessionExcludes); !ok || !reflect.DeepEqual(se.SessionExcludedFiles(), []string{"token.lock"}) {
		t.Errorf("SessionExcludedFiles = %v %v", ok, se)
	}
	if sw, ok := got.(ToolWithSQLiteWALFiles); !ok || !reflect.DeepEqual(sw.SQLiteWALFiles(), []string{"cache.db"}) {
		t.Errorf("SQLiteWALFiles = %v %v", ok, sw)
	}
	want := []DataDir{{Name: "share", HomeRelPath: ".local/share/aider"}}
	if dd, ok := got.(ToolWithDataDirs); !ok || !reflect.DeepEqual(dd.DataDirs(), want) {
		t.Errorf("DataDirs = %v %v, want %v", ok, dd, want)
	}
}

// A config_files entry of only shell-safe characters is accepted and reaches
// EssentialConfigFiles unchanged.
func TestGet_DeclaredToolConfigFilesCharset(t *testing.T) {
	writeDefinition(t, "aider", `
binary = "aider"
config_dir = ".aider"
config_files = ["sub_dir/a-b.c@d+e,f=g:h.json"]
`)
	got, err := Get("aider")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	tcf, ok := got.(ToolWithConfigDirFiles)
	if !ok {
		t.Fatal("declared tool must implement ToolWithConfigDirFiles")
	}
	if !reflect.DeepEqual(tcf.EssentialConfigFiles(), []string{"sub_dir/a-b.c@d+e,f=g:h.json"}) {
		t.Errorf("EssentialConfigFiles = %v, want the entry unchanged", tcf.EssentialConfigFiles())
	}
}

// A config_dir of only shell-safe characters is accepted and reaches
// ConfigDirName unchanged.
func TestGet_DeclaredToolConfigDirCharset(t *testing.T) {
	writeDefinition(t, "aider", `
binary = "aider"
config_dir = "sub_dir/a-b.c@d+e,f=g:h"
`)
	got, err := Get("aider")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.ConfigDirName() != "sub_dir/a-b.c@d+e,f=g:h" {
		t.Errorf("ConfigDirName = %q, want the value unchanged", got.ConfigDirName())
	}
}

// Launch, resume with an ID and resume without one pick their args.
func TestDeclaredTool_BuildCommand(t *testing.T) {
	writeDefinition(t, "aider", aiderDefinition)
	got, err := Get("aider")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	tests := []struct {
		name     string
		resume   bool
		resumeID string
		want     []string
	}{
		{"launch", false, "", []string{"aider", "--yes-always", "--session=coi-1"}},
		{"resume with id", true, "abc", []string{"aider", "--restore-chat-history", "--chat=abc"}},
		{"resume without id", true, "", []string{"aider", "--restore-chat-history"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if cmd := got.BuildCommand("coi-1", tt.resume, tt.resumeID); !reflect.DeepEqual(cmd, tt.want) {
				t.Errorf("BuildCommand = %v, want %v", cmd, tt.want)
			}
		})
	}
}

// The newest file matching [session] files names the session; a directory
// or an unsafe name does not.
func TestDeclaredTool_DiscoverSessionID(t *testing.T) {
	writeDefinition(t, "aider", aiderDefinition)
	got, err := Get("aider")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	state := t.TempDir()
	if id := got.DiscoverSessionID(state, ""); id != "" {
		t.Errorf("empty state: DiscoverSessionID = %q, want empty", id)
	}

	hist := filepath.Join(state, "history")
	if err := os.MkdirAll(hist, 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	for name, mtime := range map[string]time.Time{"older.md": old, "newer.md": time.Now(), "other.txt": time.Now().Add(time.Hour)} {
		p := filepath.Join(hist, name)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	if id := got.DiscoverSessionID(state, ""); id != "newer" {
		t.Errorf("DiscoverSessionID = %q, want newer", id)
	}

	dirMatch := filepath.Join(hist, "dir.md")
	if err := os.Mkdir(dirMatch, 0o755); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(dirMatch, later, later); err != nil {
		t.Fatal(err)
	}
	if id := got.DiscoverSessionID(state, ""); id != "newer" {
		t.Errorf("newest match a directory: DiscoverSessionID = %q, want newer", id)
	}

	unsafe := filepath.Join(hist, "x$(id).md")
	future := time.Now().Add(2 * time.Hour)
	if err := os.WriteFile(unsafe, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(unsafe, future, future); err != nil {
		t.Fatal(err)
	}
	if id := got.DiscoverSessionID(state, ""); id != "" {
		t.Errorf("unsafe newest name: DiscoverSessionID = %q, want empty", id)
	}
}

// Without auto_context_file, env or args the tool adds nothing.
func TestDeclaredTool_NoAutoContextFileSkipsContext(t *testing.T) {
	writeDefinition(t, "mini", "binary = \"mini\"\nconfig_dir = \".mini\"")
	got, err := Get("mini")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if acf := got.(ToolWithAutoContextFile).AutoContextFile(); acf != "" {
		t.Errorf("AutoContextFile = %q, want empty", acf)
	}
	if env := got.(ToolWithContainerEnv).GetContainerEnv("/workspace"); env != nil {
		t.Errorf("GetContainerEnv = %v, want nil", env)
	}
	if cmd := got.BuildCommand("s", true, "id"); !reflect.DeepEqual(cmd, []string{"mini"}) {
		t.Errorf("BuildCommand = %v, want [mini]", cmd)
	}
}

// A definition named like a built-in is not read.
func TestGet_BuiltinWinsOverDefinition(t *testing.T) {
	writeDefinition(t, "claude", `binary = "not-claude"`)
	got, err := Get("claude")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if _, ok := got.(*ClaudeTool); !ok {
		t.Errorf("Get(claude) = %T, want *ClaudeTool", got)
	}
}

// A missing or unsafe name is an unknown tool, not a config error.
func TestGet_UnknownDeclaredTool(t *testing.T) {
	writeDefinition(t, "Upper", `binary = "upper"`)
	for _, name := range []string{"nope", "../evil", "Upper"} {
		_, err := Get(name)
		var cfgErr *config.ConfigError
		if err == nil || errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "unknown tool: "+name) {
			t.Errorf("Get(%q) error = %v, want plain unknown tool error", name, err)
		}
	}
}

// An invalid definition is a config error naming the file and the key.
func TestGet_InvalidDefinition(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"bad toml", `binary = `, "invalid configuration"},
		{"unknown key", "binary = \"x\"\nlaunch = [\"a\"]", `unknown key "launch"`},
		{"no binary", `launch_args = ["a"]`, "binary is required"},
		{"unsafe binary", `binary = "x;rm"`, "[tool] binary"},
		{"unsafe launch arg", "binary = \"x\"\nlaunch_args = [\"a b\"]", "launch_args value"},
		{"unsafe resume arg", "binary = \"x\"\nresume_args = [\"$(id)\"]", "resume_args value"},
		{"unsafe continue arg", "binary = \"x\"\ncontinue_args = [\"'\"]", "continue_args value"},
		{"absolute config dir", "binary = \"x\"\nconfig_dir = \"/etc\"", "config_dir"},
		{"home as config dir", "binary = \"x\"\nconfig_dir = \".\"", "config_dir"},
		{"home via dot-dot", "binary = \"x\"\nconfig_dir = \"a/..\"", "config_dir"},
		{"parent config dir", "binary = \"x\"\nconfig_dir = \"..\"", "config_dir"},
		{"escaping config file", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"../.ssh/id_rsa\"]", "config_files"},
		{"files without config dir", "binary = \"x\"\nconfig_files = [\"a\"]", "need config_dir"},
		{"settings without file", "binary = \"x\"\nconfig_dir = \".x\"\n[sandbox_settings]\na = 1", "needs sandbox_settings_file"},
		{"escaping settings file", "binary = \"x\"\nconfig_dir = \".x\"\nsandbox_settings_file = \"../s.json\"", "sandbox_settings_file"},
		{"escaping context file", "binary = \"x\"\nconfig_dir = \".x\"\nauto_context_file = \"../c.md\"", "auto_context_file"},
		{"bad session glob", "binary = \"x\"\nconfig_dir = \".x\"\n[session]\nfiles = \"[\"", "[session] files"},
		{"bad env name", "binary = \"x\"\n[env]\n\"A-B\" = \"1\"", "env name"},
		{"escaping skills dir", "binary = \"x\"\nskills_dir = \"../s\"", "skills_dir"},
		{"memory without config dir", "binary = \"x\"\nmemory_paths = [\"m\"]", "need config_dir"},
		{"excludes without config dir", "binary = \"x\"\nsession_excluded_files = [\"e\"]", "need config_dir"},
		{"wal without config dir", "binary = \"x\"\nsqlite_wal_files = [\"a.db\"]", "need config_dir"},
		{"escaping memory path", "binary = \"x\"\nconfig_dir = \".x\"\nmemory_paths = [\"../m\"]", "memory_paths"},
		{"escaping excluded file", "binary = \"x\"\nconfig_dir = \".x\"\nsession_excluded_files = [\"/e\"]", "session_excluded_files"},
		{"escaping wal file", "binary = \"x\"\nconfig_dir = \".x\"\nsqlite_wal_files = [\"..\"]", "sqlite_wal_files"},
		{"bad data dir name", "binary = \"x\"\n[[data_dirs]]\nname = \"A/b\"\npath = \"d\"", "data_dirs name"},
		{"duplicate data dir", "binary = \"x\"\n[[data_dirs]]\nname = \"d\"\npath = \"d\"\n[[data_dirs]]\nname = \"d\"\npath = \"e\"", "used twice"},
		{"escaping data dir", "binary = \"x\"\n[[data_dirs]]\nname = \"d\"\npath = \"../d\"", "data_dirs path"},
		{"data dir from workspace", "binary = \"x\"\n[[data_dirs]]\nname = \"d\"\npath = \"d\"\nfrom_workspace = true", "built-in tools only"},
		{"data dir from container", "binary = \"x\"\n[[data_dirs]]\nname = \"d\"\npath = \"d\"\nfrom_container = true", "built-in tools only"},
		{"bundle", "binary = \"x\"\nbundle = \"claude\"", `unknown key "bundle"`},
		{"memory path with space", "binary = \"x\"\nconfig_dir = \".x\"\nmemory_paths = [\"chat history\"]", "memory_paths value"},
		{"memory path with command", "binary = \"x\"\nconfig_dir = \".x\"\nmemory_paths = [\"x;touch P\"]", "memory_paths value"},
		{"memory path with subst", "binary = \"x\"\nconfig_dir = \".x\"\nmemory_paths = [\"$(id)\"]", "memory_paths value"},
		{"memory path with glob", "binary = \"x\"\nconfig_dir = \".x\"\nmemory_paths = [\"h*\"]", "memory_paths value"},
		{"config file with space", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"a b\"]", "config_files value"},
		{"config file with command", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"x;touch P\"]", "config_files value"},
		{"config file with subst", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"$(id)\"]", "config_files value"},
		{"config file with quote", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"a'b\"]", "config_files value"},
		{"config file with backtick", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"a`id`\"]", "config_files value"},
		{"config file with glob", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"h*\"]", "config_files value"},
		{"config dir with space", "binary = \"x\"\nconfig_dir = \".a b\"", "config_dir value"},
		{"config dir with command", "binary = \"x\"\nconfig_dir = \".x;touch P\"", "config_dir value"},
		{"config dir with subst", "binary = \"x\"\nconfig_dir = \"$(id)\"", "config_dir value"},
		{"wal db not in files", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"c.yml\"]\nsqlite_wal_files = [\"a.db\"]", "must be in config_files"},
		{"wal db missing, wal listed", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"a.db-wal\"]\nsqlite_wal_files = [\"a.db\"]", "must be in config_files"},
		{"wal file not in files", "binary = \"x\"\nconfig_dir = \".x\"\nconfig_files = [\"a.db\"]\nsqlite_wal_files = [\"a.db\"]", "must be in config_files"},
		{"unsafe prompt arg", "binary = \"x\"\n[prompt]\nargs = [\"--file={prompt_file};id\"]", "[prompt] args value"},
		{"unsafe headless arg", "binary = \"x\"\n[prompt]\nstdin = true\nheadless_args = [\"$(id)\"]", "[prompt] headless_args value"},
		{"prompt args without prompt file", "binary = \"x\"\n[prompt]\nargs = [\"--message\"]", "[prompt] needs stdin = true or {prompt_file} in args"},
		{"headless args without prompt", "binary = \"x\"\n[prompt]\nheadless_args = [\"--exit\"]", "[prompt] needs stdin = true or {prompt_file} in args"},
		{"session id in prompt args", "binary = \"x\"\n[prompt]\nargs = [\"--sid={session_id}\", \"{prompt_file}\"]", "[prompt] args value \"--sid={session_id}\": {session_id} expands only in"},
		{"session id in headless args", "binary = \"x\"\n[prompt]\nstdin = true\nheadless_args = [\"--session={session_id}\"]", "[prompt] headless_args value \"--session={session_id}\": {session_id}"},
		{"workspace in prompt args", "binary = \"x\"\n[prompt]\nargs = [\"--cwd={workspace}\", \"{prompt_file}\"]", "[prompt] args value \"--cwd={workspace}\": {workspace} expands only in [env] values"},
		{"workspace in headless args", "binary = \"x\"\n[prompt]\nstdin = true\nheadless_args = [\"--root={workspace}\"]", "[prompt] headless_args value \"--root={workspace}\": {workspace} expands only in [env] values"},
		{"prompt file in headless args", "binary = \"x\"\n[prompt]\nstdin = true\nheadless_args = [\"run\", \"--file={prompt_file}\"]", "put {prompt_file} in [prompt] args"},
		{"workspace in launch args", "binary = \"x\"\nlaunch_args = [\"--cwd={workspace}\"]", "launch_args value \"--cwd={workspace}\": {workspace} expands only in [env] values"},
		{"workspace in resume args", "binary = \"x\"\nresume_args = [\"--cwd={workspace}\"]", "resume_args value \"--cwd={workspace}\": {workspace} expands only in [env] values"},
		{"workspace in continue args", "binary = \"x\"\ncontinue_args = [\"--cwd={workspace}\"]", "continue_args value \"--cwd={workspace}\": {workspace} expands only in [env] values"},
		{"prompt file in launch args", "binary = \"x\"\nlaunch_args = [\"--file={prompt_file}\"]", "launch_args value \"--file={prompt_file}\": {prompt_file} expands only in [prompt] args"},
		{"prompt file in resume args", "binary = \"x\"\nresume_args = [\"--file={prompt_file}\"]", "resume_args value \"--file={prompt_file}\": {prompt_file} expands only in [prompt] args"},
		{"prompt file in continue args", "binary = \"x\"\ncontinue_args = [\"--file={prompt_file}\"]", "continue_args value \"--file={prompt_file}\": {prompt_file} expands only in [prompt] args"},
		{"session id in continue args", "binary = \"x\"\ncontinue_args = [\"--sid={session_id}\"]", "continue_args value \"--sid={session_id}\": {session_id} expands only in launch_args and resume_args"},
		{"duplicate data dir path", "binary = \"x\"\n[[data_dirs]]\nname = \"d\"\npath = \"d\"\n[[data_dirs]]\nname = \"e\"\npath = \"./d\"", "path \"./d\" is used twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeDefinition(t, "bad", tt.content)
			_, err := Get("bad")
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("Get error = %v, want *config.ConfigError", err)
			}
			if !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), DefinitionFileName) {
				t.Errorf("Get error = %q, want it to contain %q and the file name", err, tt.want)
			}
		})
	}
}

// Without resume_args, a resume with a found session ID uses continue_args.
func TestDeclaredTool_ResumeWithoutResumeArgs(t *testing.T) {
	writeDefinition(t, "cont", "binary = \"cont\"\ncontinue_args = [\"--continue\"]")
	got, err := Get("cont")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if cmd := got.BuildCommand("s", true, "abc"); !reflect.DeepEqual(cmd, []string{"cont", "--continue"}) {
		t.Errorf("BuildCommand = %v, want [cont --continue]", cmd)
	}
}

// An unsafe [tool] binary keeps the definition's binary.
func TestDeclaredTool_SetBinaryIgnoresUnsafeValue(t *testing.T) {
	got := NewDeclared(&Definition{Name: "x", Binary: "x"})
	got.SetBinary("x; id")
	if got.Binary() != "x" {
		t.Errorf("Binary = %q after an unsafe SetBinary, want x", got.Binary())
	}
}

// DeclaredTools leaves out built-in names, invalid definitions and plain files.
func TestDeclaredTools(t *testing.T) {
	writeDefinition(t, "aider", `binary = "aider"`)
	home := os.Getenv("HOME")
	for name, def := range map[string]string{"claude": `binary = "x"`, "broken": `binary = "x; id"`} {
		addDefinition(t, name, def)
	}
	if err := os.WriteFile(filepath.Join(home, ".coi", "tools", "notes.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	got := DeclaredTools()
	if len(got) != 1 || got[0].Name() != "aider" || got[0].Binary() != "aider" {
		t.Errorf("DeclaredTools = %v, want the aider tool only", got)
	}
}

// A tool dir that is a symlink (dotfile managers) is listed.
func TestDeclaredTools_SymlinkedDir(t *testing.T) {
	writeDefinition(t, "aider", `binary = "aider"`)
	home := os.Getenv("HOME")
	tools := filepath.Join(home, ".coi", "tools")
	if err := os.Rename(filepath.Join(tools, "aider"), filepath.Join(home, "aider-dotfiles")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "aider-dotfiles"), filepath.Join(tools, "aider")); err != nil {
		t.Fatal(err)
	}
	if got := DeclaredTools(); len(got) != 1 || got[0].Name() != "aider" {
		t.Errorf("DeclaredTools = %v, want the symlinked aider tool", got)
	}
}

// BuildCommandLaunch passes the prompt as [prompt] declares it, adds
// headless_args only in print mode, and sends the prompt out-of-band for a
// tool without [prompt].
func TestDeclaredTool_BuildCommandLaunch(t *testing.T) {
	const fileArgs = "binary = \"ag\"\nlaunch_args = [\"--id={session_id}\"]\nresume_args = [\"--chat={session_id}\"]\n" +
		"[prompt]\nargs = [\"--message-file\", \"{prompt_file}\"]\nheadless_args = [\"--exit\"]\n"
	const stdinArgs = "binary = \"ag\"\n[prompt]\nstdin = true\nheadless_args = [\"run\"]\n"
	tests := []struct {
		name    string
		def     string
		spec    LaunchSpec
		want    []string
		wantErr error
	}{
		{
			"file arg", fileArgs,
			LaunchSpec{SessionID: "s", PromptFile: "/p"},
			[]string{"ag", "--id=s", "--message-file", "/p"},
			nil,
		},
		{
			"file arg print", fileArgs,
			LaunchSpec{SessionID: "s", PromptFile: "/p", Print: true},
			[]string{"ag", "--id=s", "--exit", "--message-file", "/p"},
			nil,
		},
		{
			"file arg resume", fileArgs,
			LaunchSpec{SessionID: "s", Resume: true, ResumeSessionID: "c1", PromptFile: "/p"},
			[]string{"ag", "--chat=c1", "--message-file", "/p"},
			nil,
		},
		{"no prompt", fileArgs, LaunchSpec{SessionID: "s"}, []string{"ag", "--id=s"}, nil},
		{"stdin", stdinArgs, LaunchSpec{SessionID: "s", PromptFile: "/p"}, []string{"ag", "</p"}, nil},
		{
			"stdin print", stdinArgs,
			LaunchSpec{SessionID: "s", PromptFile: "/p", Print: true},
			[]string{"ag", "run", "</p"},
			nil,
		},
		{"no [prompt]", "binary = \"ag\"", LaunchSpec{SessionID: "s", PromptFile: "/p"}, nil, ErrPromptOutOfBand},
		{"no [prompt], no prompt", "binary = \"ag\"", LaunchSpec{SessionID: "s"}, []string{"ag"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeDefinition(t, "ag", tt.def)
			got, err := Get("ag")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			cmd, err := got.(ToolWithPrompt).BuildCommandLaunch(tt.spec)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("BuildCommandLaunch error = %v, want %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(cmd, tt.want) {
				t.Errorf("BuildCommandLaunch = %q, want %q", cmd, tt.want)
			}
		})
	}
}

// No declared tool has a system prompt: a spec asking for one fails.
func TestDeclaredTool_BuildCommandLaunchRejectsSystemPrompt(t *testing.T) {
	writeDefinition(t, "ag", "binary = \"ag\"\n[prompt]\nstdin = true\n")
	got, err := Get("ag")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	_, err = got.(ToolWithPrompt).BuildCommandLaunch(LaunchSpec{SessionID: "s", PromptFile: "/p", SystemPromptFile: "/sp"})
	if err == nil || !strings.Contains(err.Error(), `tool "ag" has no system-prompt support`) {
		t.Errorf("BuildCommandLaunch error = %v, want a system-prompt error", err)
	}
}

// coi run --prompt needs a declared prompt and headless_args.
func TestDeclaredTool_HasHeadlessPrompt(t *testing.T) {
	tests := []struct {
		name string
		def  string
		want bool
	}{
		{"stdin and headless args", "binary = \"ag\"\n[prompt]\nstdin = true\nheadless_args = [\"run\"]", true},
		{"file arg and headless args", "binary = \"ag\"\n[prompt]\nargs = [\"-f={prompt_file}\"]\nheadless_args = [\"-q\"]", true},
		{"no headless args", "binary = \"ag\"\n[prompt]\nstdin = true", false},
		{"no [prompt]", "binary = \"ag\"", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeDefinition(t, "ag", tt.def)
			got, err := Get("ag")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if h := got.(*DeclaredTool).HasHeadlessPrompt(); h != tt.want {
				t.Errorf("HasHeadlessPrompt = %v, want %v", h, tt.want)
			}
		})
	}
}
