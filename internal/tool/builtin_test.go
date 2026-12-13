package tool

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// builtinValues is what a built-in tool reports through the interfaces its
// embedded tool.toml feeds.
type builtinValues struct {
	binary, configDir, sandboxFile, contextFile, skillsDir string
	files, memory, excluded, wal                           []string
	alwaysSetup                                            bool
	dataDirs                                               []DataDir
	launch, resume, cont                                   []string
	env                                                    map[string]string
}

// valuesOf reads builtinValues from t.
func valuesOf(t Tool) builtinValues {
	v := builtinValues{binary: t.Binary(), configDir: t.ConfigDirName()}
	cf := t.(ToolWithConfigDirFiles)
	v.files, v.sandboxFile, v.alwaysSetup = cf.EssentialConfigFiles(), cf.SandboxSettingsFileName(), cf.AlwaysSetupConfig()
	if a, ok := t.(ToolWithAutoContextFile); ok {
		v.contextFile = a.AutoContextFile()
	}
	if s, ok := t.(ToolWithSkillsDir); ok {
		v.skillsDir = s.SkillsDir()
	}
	if m, ok := t.(ToolWithMemoryPaths); ok {
		v.memory = m.MemoryPaths()
	}
	if e, ok := t.(ToolWithSessionExcludes); ok {
		v.excluded = e.SessionExcludedFiles()
	}
	if w, ok := t.(ToolWithSQLiteWALFiles); ok {
		v.wal = w.SQLiteWALFiles()
	}
	if d, ok := t.(ToolWithDataDirs); ok {
		v.dataDirs = d.DataDirs()
	}
	v.launch = t.BuildCommand("coi-id", false, "")
	v.resume = t.BuildCommand("coi-id", true, "tool-id")
	v.cont = t.BuildCommand("coi-id", true, "")
	if e, ok := t.(ToolWithContainerEnv); ok {
		v.env = e.GetContainerEnv("/workspace")
	}
	return v
}

// Each built-in reports the same values it had as Go literals before its
// data moved to builtin/<name>/tool.toml.
func TestBuiltinDefinitions_MatchGoValues(t *testing.T) {
	want := map[string]builtinValues{
		"claude": {
			binary: "claude", configDir: ".claude", sandboxFile: "settings.json", contextFile: ".claude/CLAUDE.md",
			skillsDir: ".claude/skills", files: []string{".credentials.json", "config.yml", "settings.json", "CLAUDE.md"},
			memory: []string{
				"projects", "agent-memory", "history.jsonl", "todos", "tasks", "plans", "file-history",
				"shell-snapshots", "session-env", "paste-cache",
			},
			launch: []string{"claude", "--verbose", "--permission-mode", "bypassPermissions", "--session-id", "coi-id"},
			resume: []string{"claude", "--verbose", "--permission-mode", "bypassPermissions", "--resume", "tool-id"},
			cont:   []string{"claude", "--verbose", "--permission-mode", "bypassPermissions", "--resume"},
			env:    map[string]string{},
		},
		"codex": {
			binary: "codex", configDir: ".codex", contextFile: ".codex/AGENTS.md", skillsDir: ".codex/skills",
			files:  []string{"auth.json", "config.toml", "AGENTS.md"},
			memory: []string{"sessions", "archived_sessions", "history.jsonl", "memories"},
			launch: []string{"codex", "--dangerously-bypass-approvals-and-sandbox"},
			resume: []string{"codex", "resume", "tool-id", "--dangerously-bypass-approvals-and-sandbox"},
			cont:   []string{"codex", "resume", "--last", "--dangerously-bypass-approvals-and-sandbox"},
		},
		"opencode": {
			binary: "opencode", configDir: ".config/opencode", sandboxFile: "opencode.json", alwaysSetup: true,
			skillsDir: ".config/opencode/skills", files: []string{"opencode.json", "tui.json"},
			dataDirs: []DataDir{
				{Name: "share", HomeRelPath: ".local/share/opencode", FromWorkspace: true},
				{Name: "state", HomeRelPath: ".local/state/opencode", FromWorkspace: true},
			},
			launch: []string{"opencode", "--auto"},
			resume: []string{"opencode", "--auto", "--session", "tool-id"},
			cont:   []string{"opencode", "--auto", "--continue"},
			env:    map[string]string{},
		},
		"opencode2": {
			binary: "opencode2", configDir: ".config/opencode", sandboxFile: "opencode.json", alwaysSetup: true,
			skillsDir: ".config/opencode/skills", files: []string{"opencode.json", "cli.json"},
			excluded: []string{"service.json"},
			dataDirs: []DataDir{
				{Name: "share", HomeRelPath: ".local/share/opencode"},
				{Name: "state", HomeRelPath: ".local/state/opencode"},
				{Name: "plan", HomeRelPath: ".opencode/plan", FromContainer: true},
			},
			launch: []string{"opencode2", "--standalone", "--auto"},
			resume: []string{"opencode2", "--standalone", "--auto", "--session", "tool-id"},
			cont:   []string{"opencode2", "--standalone", "--auto", "--continue"},
			env:    map[string]string{},
		},
		"pi": {
			binary: "pi", configDir: ".pi/agent", sandboxFile: "settings.json", alwaysSetup: true,
			skillsDir: ".pi/agent/skills", files: []string{"settings.json", "models.json", "auth.json", "AGENTS.md"},
			launch: []string{"pi"},
			resume: []string{"pi", "--continue"},
			cont:   []string{"pi", "--continue"},
			env:    map[string]string{"PI_CODING_AGENT_SESSION_DIR": "/workspace/.pi-sessions"},
		},
		"omp": {
			binary: "omp", configDir: ".omp", alwaysSetup: true, skillsDir: ".agents/skills",
			files:  []string{"agent/config.yml", "agent/models.yml", "agent/agent.db", "agent/agent.db-wal", "agent/AGENTS.md"},
			wal:    []string{"agent/agent.db"},
			launch: []string{"omp"},
			resume: []string{"omp", "--continue"},
			cont:   []string{"omp", "--continue"},
			env: map[string]string{
				"PI_CODING_AGENT_SESSION_DIR": "/workspace/.omp-sessions",
				"OMP_SESSION_DIR":             "/workspace/.omp-sessions",
			},
		},
		"goose": {
			binary: "goose", configDir: ".config/goose", contextFile: ".config/goose/.goosehints", skillsDir: ".agents/skills",
			files: []string{
				"config.yaml", "secrets.yaml", ".goosehints", "AGENTS.md",
				"chatgpt_codex/tokens.json", "githubcopilot/info.json",
				"gemini_oauth/tokens.json", "xai_oauth/tokens.json", "kimicode/token.json",
			},
			memory:   []string{"memory"},
			excluded: []string{"tls", "roaming_node_key"},
			dataDirs: []DataDir{
				{Name: "share", HomeRelPath: ".local/share/goose"},
				{Name: "state", HomeRelPath: ".local/state/goose"},
			},
			launch: []string{"goose", "session"},
			resume: []string{"goose", "session", "--resume", "--session-id", "tool-id"},
			cont:   []string{"goose", "session"},
			env:    map[string]string{"GOOSE_MODE": "auto"},
		},
	}
	for _, name := range ListSupported() {
		t.Run(name, func(t *testing.T) {
			tl, err := Get(name)
			if err != nil {
				t.Fatal(err)
			}
			if got := valuesOf(tl); !reflect.DeepEqual(got, want[name]) {
				t.Errorf("values =\n%+v\nwant\n%+v", got, want[name])
			}
		})
	}
}

// Every registered built-in has an embedded definition and every embedded
// definition is a registered built-in.
func TestBuiltinDefinitions_MatchRegistry(t *testing.T) {
	names := make([]string, 0, len(builtins()))
	for n := range builtins() {
		names = append(names, n)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, ListSupported()) {
		t.Errorf("embedded definitions %v, registry %v", names, ListSupported())
	}
}

// A built-in definition names a known bundle and leaves the bundle's keys to
// it, so each config file list has one copy.
func TestDecodeBuiltin_Invalid(t *testing.T) {
	for _, tt := range []struct{ name, data, want string }{
		{"no bundle", `binary = "x"`, `unknown credential bundle ""`},
		{"unknown bundle", "binary = \"x\"\nbundle = \"nope\"", `unknown credential bundle "nope"`},
		{"config dir twice", "binary = \"x\"\nbundle = \"pi\"\nconfig_dir = \".pi\"", "come from bundle"},
		{"wal files twice", "binary = \"x\"\nbundle = \"pi\"\nsqlite_wal_files = [\"a.db\"]", "come from bundle"},
		{"unknown key", "binary = \"x\"\nbundle = \"pi\"\nlaunch = []", `unknown key "launch"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeBuiltin("x", "builtin/x/tool.toml", []byte(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("decodeBuiltin error = %v, want %q", err, tt.want)
			}
		})
	}
}
