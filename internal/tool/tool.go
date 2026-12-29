// Package tool defines the AI coding tools that coi can run in containers (the
// tools registered in registry.go): how each is launched, resumed and
// configured for sandboxed, permission-bypassing operation.
package tool

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"text/template"
	"time"
	"unicode/utf16"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/tool/credentials"
)

//go:embed templates/sandbox_context.md.tmpl
var sandboxContextTemplate string

// mustBundle looks up a named credential bundle from the embedded catalog
// (internal/tool/credentials). Panics if missing — a builtin tool
// referencing an unknown bundle name is a programming error (a typo in this
// package or a catalog entry that was renamed/removed), not a runtime
// condition to recover from.
func mustBundle(name string) credentials.Bundle {
	b, ok := credentials.Lookup(name)
	if !ok {
		panic(fmt.Sprintf("tool: unknown credential bundle %q", name))
	}
	return b
}

// ConversationChecker is a tool that can tell from a saved state directory
// whether it holds a conversation to resume. A tool without it (one that
// resumes "the latest" with no ID, such as pi or omp) is always resumed.
type ConversationChecker interface {
	// HasConversation reports whether stateDir (the saved config directory)
	// holds a conversation the tool can resume in the project of
	// workspacePath, the workspace path inside the container the session
	// ran in (see Tool.DiscoverSessionID).
	HasConversation(stateDir, workspacePath string) bool
}

// Tool represents an AI coding tool that can be run in Coi containers
type Tool interface {
	// Name returns the tool name (e.g., "claude", "aider", "cursor")
	Name() string

	// Binary returns the binary name to execute
	Binary() string

	// ConfigDirName returns config directory name (e.g., ".claude", ".config/opencode")
	// Return "" if tool uses ENV API keys instead of config files
	ConfigDirName() string

	// SessionsDirName returns the sessions directory name for this tool
	// (e.g., "sessions-claude", "sessions-aider")
	SessionsDirName() string

	// BuildCommand builds the command line for execution
	// sessionID: Coi session ID
	// resume: whether to resume an existing session
	// resumeSessionID: the tool's internal session ID (if resuming)
	BuildCommand(sessionID string, resume bool, resumeSessionID string) []string

	// DiscoverSessionID finds the tool's internal session ID from saved state
	// stateDir: path to the tool's config directory with saved state
	// workspacePath: the workspace path inside the container the session ran
	// in ("/workspace" by default, the host path with preserve_workspace_path
	// or a linked worktree). Tools that store conversations per project
	// directory (Claude) look only in the one this path names; others ignore
	// it.
	// Return "" if tool doesn't support session resume (will start fresh each time)
	DiscoverSessionID(stateDir, workspacePath string) string

	// GetSandboxSettings returns settings to inject for sandbox/bypass permissions
	// Return empty map if tool doesn't need settings injection
	GetSandboxSettings() map[string]interface{}
}

// ToolWithConfigDirFiles is implemented by every tool that uses a config
// directory (ConfigDirName != ""). It tells setupCLIConfig which files to
// copy, where to inject sandbox settings, and whether a sibling state file
// (e.g. ~/.claude.json) exists.
type ToolWithConfigDirFiles interface {
	Tool

	// EssentialConfigFiles returns filenames inside the config directory
	// that should be copied from the host (e.g. ["settings.json", ".credentials.json"]).
	EssentialConfigFiles() []string

	// SandboxSettingsFileName returns the filename inside the config directory
	// where GetSandboxSettings() should be injected (e.g. "settings.json", "opencode.json").
	SandboxSettingsFileName() string

	// StateConfigFileName returns the name of a JSON state file that lives as
	// a sibling next to the config directory (e.g. ".claude.json").
	// Return "" if the tool has no such file.
	StateConfigFileName() string

	// AlwaysSetupConfig returns true if setupCLIConfig should run even when
	// the host config directory doesn't exist (e.g. opencode needs sandbox
	// injection regardless). Return false to skip setup when there's nothing
	// to copy from the host (e.g. Claude needs credentials from ~/.claude).
	AlwaysSetupConfig() bool
}

// ToolWithStateSettings is implemented by a tool whose state config file
// (StateConfigFileName) needs entries derived from that file's own contents,
// such as per-account "already shown" markers for startup dialogs. coi merges
// the returned entries into the copied state file alongside
// GetSandboxSettings(). Return nil when there is nothing to add.
type ToolWithStateSettings interface {
	StateSettings(stateContent []byte) map[string]interface{}
}

// ToolWithSQLiteWALFiles is implemented by a tool whose config files include
// SQLite DBs in WAL mode (omp's agent.db).
type ToolWithSQLiteWALFiles interface {
	// SQLiteWALFiles returns those DBs, as paths inside the config directory.
	// On resume, coi removes the container's "<db>-wal" and "<db>-shm" before
	// pushing a DB the host has.
	SQLiteWALFiles() []string
}

// ClaudeTool implements Tool for Claude Code
type ClaudeTool struct {
	effortLevel    string // "low", "medium", "high", "xhigh", "max", "auto" — empty means unset (user controls interactively)
	model          string // Claude model, delivered as ANTHROPIC_MODEL — empty means unset (Claude Code's own default)
	permissionMode string // "bypass" (default) or "interactive"
	binary         string // [tool] binary override; empty means "claude"
}

// NewClaude creates a new Claude tool instance
func NewClaude() Tool {
	return &ClaudeTool{}
}

// Name returns "claude".
func (c *ClaudeTool) Name() string {
	return "claude"
}

// Binary returns the executable to launch: the [tool] binary override if set,
// else "claude".
func (c *ClaudeTool) Binary() string {
	if c.binary != "" {
		return c.binary
	}
	return mustBuiltin("claude").Binary
}

// SetBinary implements ToolWithBinary: the executable to launch instead of
// "claude" ([tool] binary). An empty or unsafe value leaves the default.
func (c *ClaudeTool) SetBinary(path string) {
	if path != "" && ValidateBinary(path) == nil {
		c.binary = path
	}
}

// ConfigDirName returns the Claude config directory (~/.claude).
func (c *ClaudeTool) ConfigDirName() string {
	return mustBuiltin("claude").ConfigDir
}

// SessionsDirName returns "sessions-claude".
func (c *ClaudeTool) SessionsDirName() string {
	return "sessions-claude"
}

// BuildCommand builds the claude launch command. It adds
// --permission-mode bypassPermissions unless in interactive mode, and either
// --resume [id] when resuming or --session-id <sessionID> for a new session.
func (c *ClaudeTool) BuildCommand(sessionID string, resume bool, resumeSessionID string) []string {
	// Base command with flags
	cmd := []string{c.Binary(), "--verbose"}

	// Only add bypass permissions when not in interactive mode
	if c.permissionMode != string(config.PermissionModeInteractive) {
		cmd = append(cmd, "--permission-mode", "bypassPermissions")
	}

	// Add session/resume flag
	if resume {
		if resumeSessionID != "" {
			cmd = append(cmd, "--resume", resumeSessionID)
		} else {
			cmd = append(cmd, "--resume")
		}
	} else {
		cmd = append(cmd, "--session-id", sessionID)
	}

	return cmd
}

// uuidPattern is a hex UUID of any version, the format of a Claude conversation
// file name and of the ID in a codex rollout file name.
const uuidPattern = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`

// claudeTranscriptFile matches a Claude conversation file name (<uuid>.jsonl)
// and captures the UUID. The ID goes unquoted into the launch command, so only
// a full-name match is accepted: a file the agent left under any other name
// (`;`, `$(`, quotes, spaces, a leading `-`, a trailing newline) is ignored.
var claudeTranscriptFile = regexp.MustCompile(`^(` + uuidPattern + `)\.jsonl$`)

// claudeProjectDirMax is the length Claude Code allows a projects/ directory
// name before it cuts it to this many characters and appends a hash of the
// full path (see claudePathHash).
const claudeProjectDirMax = 200

// claudeProjectDirName returns the name Claude Code gives the projects/
// directory of the workspace at workspacePath: every non-alphanumeric UTF-16
// code unit becomes "-", and a name longer than claudeProjectDirMax is cut
// to it with claudePathHash appended. An empty workspacePath names no
// directory and finds nothing. Verified against Claude Code 2.1.346, the
// version internal/image/build.sh installs.
func claudeProjectDirName(workspacePath string) string {
	units := utf16.Encode([]rune(workspacePath))
	name := make([]byte, 0, len(units))
	for _, u := range units {
		if (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') {
			name = append(name, byte(u))
		} else {
			name = append(name, '-')
		}
	}
	if len(name) > claudeProjectDirMax {
		h := int64(claudePathHash(workspacePath))
		if h < 0 {
			h = -h // JS Math.abs(-2147483648) is 2147483648
		}
		return string(name[:claudeProjectDirMax]) + "-" + strconv.FormatInt(h, 36)
	}
	return string(name)
}

// claudePathHash is the hash Claude Code appends to a cut projects/ directory
// name: h = 31*h + code unit over the raw path's UTF-16 code units, wrapping
// at 32 bits like the JS it runs in.
func claudePathHash(path string) int32 {
	var h int32
	for _, u := range utf16.Encode([]rune(path)) {
		h = h*31 + int32(u)
	}
	return h
}

// claudeTranscripts scans the UUID-named transcripts in the projects
// directory of workspacePath (see claudeProjectDirName); both
// DiscoverSessionID and HasConversation use it, so they cannot disagree about
// which files count.
func claudeTranscripts(stateDir, workspacePath string) []claudeTranscript {
	projectsDir := filepath.Join(stateDir, "projects", claudeProjectDirName(workspacePath))
	entries, err := os.ReadDir(projectsDir)
	if err != nil {
		return nil
	}
	var out []claudeTranscript
	for _, entry := range entries {
		m := claudeTranscriptFile.FindStringSubmatch(entry.Name())
		if entry.IsDir() || m == nil {
			continue
		}
		out = append(out, scanClaudeTranscript(filepath.Join(projectsDir, entry.Name()), m[1]))
	}
	return out
}

// DiscoverSessionID returns the ID of the most recently active conversation
// in the projects directory of workspacePath, or "" if there is none. Only
// that directory is searched: coi never resumes a conversation saved under
// another project directory, even though Claude itself also finds an ID
// saved in another worktree of the same git repository — keeping each
// workspace's conversation its own is coi's choice, not a Claude limit.
// Only <uuid>.jsonl files count (see claudeTranscriptFile). One saved
// session can hold several transcripts — `/clear` and resuming another
// conversation each start a new <id>.jsonl — so the latest one is picked,
// not the first by name
// (which could resume a stale or empty conversation Claude then refuses with
// "No conversation found"). Transcripts with a user/assistant message beat
// those without; recency is the newest message timestamp inside the file,
// falling back to mtime (a session saved by `incus file pull` may not keep it).
func (c *ClaudeTool) DiscoverSessionID(stateDir, workspacePath string) string {
	var best claudeTranscript
	for _, t := range claudeTranscripts(stateDir, workspacePath) {
		if best.id == "" || t.newerThan(best) {
			best = t
		}
	}
	return best.id
}

// HasConversation reports whether the projects directory of workspacePath
// holds a UUID-named transcript with a user or assistant message. One without
// (a session left before anything was sent) is refused by Claude with "No
// conversation found".
func (c *ClaudeTool) HasConversation(stateDir, workspacePath string) bool {
	for _, t := range claudeTranscripts(stateDir, workspacePath) {
		if t.hasMessages {
			return true
		}
	}
	return false
}

// claudeTranscript is what DiscoverSessionID ranks a transcript by.
type claudeTranscript struct {
	id          string
	hasMessages bool
	lastMessage string // newest message timestamp (RFC 3339, sorts lexically)
	modTime     time.Time
}

func (t claudeTranscript) newerThan(o claudeTranscript) bool {
	if t.hasMessages != o.hasMessages {
		return t.hasMessages
	}
	if t.lastMessage != o.lastMessage {
		return t.lastMessage > o.lastMessage
	}
	return t.modTime.After(o.modTime)
}

func scanClaudeTranscript(path, id string) claudeTranscript {
	t := claudeTranscript{id: id}
	if info, err := os.Stat(path); err == nil {
		t.modTime = info.ModTime()
	}
	f, err := os.Open(path)
	if err != nil {
		return t
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024*1024) // tool results make long lines
	for sc.Scan() {
		line := sc.Bytes()
		// Cheap pre-filter: only message entries are decoded.
		if !bytes.Contains(line, []byte(`"type":"user"`)) && !bytes.Contains(line, []byte(`"type":"assistant"`)) {
			continue
		}
		var e struct {
			Type      string `json:"type"`
			Timestamp string `json:"timestamp"`
		}
		if json.Unmarshal(line, &e) != nil || (e.Type != "user" && e.Type != "assistant") {
			continue
		}
		t.hasMessages = true
		if e.Timestamp > t.lastMessage {
			t.lastMessage = e.Timestamp
		}
	}
	return t
}

// GetSandboxSettings returns the settings.json entries to inject: bypass
// permission flags (unless in interactive mode), effort-prompt suppression, and
// an env block carrying the configured effort level and model, if set.
func (c *ClaudeTool) GetSandboxSettings() map[string]interface{} {
	settings := map[string]interface{}{}

	// Only inject bypass permission settings when not in interactive mode
	if c.permissionMode != string(config.PermissionModeInteractive) {
		settings["allowDangerouslySkipPermissions"] = true
		settings["bypassPermissionsModeAccepted"] = true
		settings["skipDangerousModePermissionPrompt"] = true
		settings["permissions"] = map[string]interface{}{
			"defaultMode": "bypassPermissions",
		}
	}

	// Suppress the effort-level startup prompt without locking the level itself.
	settings["effortLevelAccepted"] = true
	settings["hasSeenEffortPrompt"] = true
	settings["effortCalloutDismissed"] = true

	// Build the Claude Code env block from the explicitly-configured knobs. Each
	// is injected only when set; unset means Claude uses its own default (and, for
	// effort, the user can still change it interactively).
	env := map[string]string{}

	// Setting CLAUDE_CODE_EFFORT_LEVEL locks the level and prevents changes.
	if c.effortLevel != "" {
		settings["effortLevel"] = c.effortLevel
		env["CLAUDE_CODE_EFFORT_LEVEL"] = c.effortLevel
	}

	// ANTHROPIC_MODEL selects the model Claude Code runs (e.g. "opus",
	// "claude-opus-4-8"). Configured via [tool.claude] model.
	if c.model != "" {
		env["ANTHROPIC_MODEL"] = c.model
	}

	if len(env) > 0 {
		settings["env"] = env
	}

	return settings
}

// claudeDialogMarkerKeys are the ~/.claude.json lists in which Claude Code
// records the IDs it has already shown the autocompact-window announcement to
// ("Autocompact now defaults to 400k tokens"): the dialog itself and its
// one-line follow-up notice. Dismissing the dialog with Esc adds the current
// ID to both. The dialog blocks startup until answered, which stalls
// unattended runs, and ephemeral containers get a fresh copy of the host's
// state file every session, so it would come back each time.
var claudeDialogMarkerKeys = []string{"lowerAutoWindowAskedOf", "lowerAutoWindowToldTo"}

// StateSettings implements ToolWithStateSettings: it marks the autocompact
// announcement as seen for the account in the state file. Claude Code keys the
// markers by the account UUID, falling back to the device ID (userID) when no
// account is logged in, so both are added. The autocompact window itself is
// left alone; the user can still change it with /autocompact.
func (c *ClaudeTool) StateSettings(stateContent []byte) map[string]interface{} {
	var state map[string]interface{}
	if json.Unmarshal(stateContent, &state) != nil {
		return nil
	}
	var ids []string
	if account, ok := state["oauthAccount"].(map[string]interface{}); ok {
		if uuid, ok := account["accountUuid"].(string); ok && uuid != "" {
			ids = append(ids, uuid)
		}
	}
	if userID, ok := state["userID"].(string); ok && userID != "" {
		ids = append(ids, userID)
	}
	if len(ids) == 0 {
		return nil
	}

	settings := map[string]interface{}{}
	for _, key := range claudeDialogMarkerKeys {
		existing, _ := state[key].([]interface{})
		merged := append([]interface{}{}, existing...)
		for _, id := range ids {
			seen := false
			for _, e := range existing {
				if e == id {
					seen = true
					break
				}
			}
			if !seen {
				merged = append(merged, id)
			}
		}
		settings[key] = merged
	}
	return settings
}

// EssentialConfigFiles implements ToolWithConfigDirFiles.
func (c *ClaudeTool) EssentialConfigFiles() []string {
	return mustBuiltin("claude").ConfigFiles
}

// SandboxSettingsFileName implements ToolWithConfigDirFiles.
func (c *ClaudeTool) SandboxSettingsFileName() string {
	return mustBuiltin("claude").SandboxSettingsFile
}

// StateConfigFileName implements ToolWithConfigDirFiles.
// Claude uses ~/.claude.json as a sibling state file next to ~/.claude/.
func (c *ClaudeTool) StateConfigFileName() string { return mustBundle("claude").StateFile }

// MemoryPaths implements ToolWithMemoryPaths.
func (c *ClaudeTool) MemoryPaths() []string { return mustBuiltin("claude").MemoryPaths }

// AlwaysSetupConfig implements ToolWithConfigDirFiles.
// Claude needs credentials from ~/.claude, so skip setup when host dir is missing.
func (c *ClaudeTool) AlwaysSetupConfig() bool { return mustBuiltin("claude").AlwaysSetupConfig }

// SkillsDir implements ToolWithSkillsDir: Claude Code loads user skills from
// ~/.claude/skills/<name>/SKILL.md.
func (c *ClaudeTool) SkillsDir() string { return mustBuiltin("claude").SkillsDir }

// AutoContextFile implements ToolWithAutoContextFile.
// Claude Code automatically reads ~/.claude/CLAUDE.md as user-level instructions.
func (c *ClaudeTool) AutoContextFile() string { return mustBuiltin("claude").autoContextPath() }

// KeychainCredential implements ToolWithKeychainCredential. On macOS Claude Code
// stores its OAuth token in the login Keychain, not in ~/.claude/.credentials.json.
func (c *ClaudeTool) KeychainCredential() (service, filename string) {
	b := mustBundle("claude")
	return b.KeychainService, b.KeychainFile
}

// SetEffortLevel sets the effort level for Claude Code.
// Valid values: "low", "medium", "high", "xhigh", "max", "auto".
// When set, CLAUDE_CODE_EFFORT_LEVEL is injected and locks the level for the session.
// When empty (default), the user can change the effort level interactively inside Claude.
func (c *ClaudeTool) SetEffortLevel(level string) {
	c.effortLevel = level
}

// ToolWithEffortLevel is an optional interface for tools that support
// configurable effort levels (e.g., Claude's low/medium/high effort).
type ToolWithEffortLevel interface {
	Tool
	// SetEffortLevel sets the effort level for the tool.
	// Valid values depend on the tool (e.g., "low", "medium", "high" for Claude).
	SetEffortLevel(level string)
}

// ToolWithKeychainCredential is an optional interface for tools whose
// credential, on macOS, lives in the login Keychain rather than as a file coi
// can seed (e.g. Claude Code's "Claude Code-credentials" item instead of
// ~/.claude/.credentials.json). When coi runs inside a macOS VM it can't read
// the Keychain, so it uses this to hint the user how to materialize the
// credential on the Mac (#818).
type ToolWithKeychainCredential interface {
	Tool
	// KeychainCredential returns the macOS Keychain service name and the config-
	// dir filename it would populate. Empty strings disable the hint.
	KeychainCredential() (service, filename string)
}

// ToolWithSealedCredentials is an optional interface for tools whose copied
// credential store can hold entries encrypted with a key that stays on the
// host (e.g. omp's agent.db, sealed with a master key held in the host's OS
// credential vault). The container has no vault, so those entries are
// unusable there; coi probes the store it copies at session setup and warns
// with the host-side fix.
type ToolWithSealedCredentials interface {
	Tool
	// SealedCredentialsProbe returns the store's path relative to the tool's
	// config dir and a read-only SQL query that prints exactly `1` when the
	// store holds sealed entries and nothing otherwise; coi warns only on
	// that exact output. Empty strings disable the probe.
	SealedCredentialsProbe() (db, query string)
	// SealedCredentialsWarning is the one-line warning naming the host-side
	// fix. It must never suggest moving the key into the container.
	SealedCredentialsWarning() string
}

// SetModel sets the model for Claude Code.
// The value is passed through verbatim as ANTHROPIC_MODEL (e.g. "opus",
// "claude-opus-4-8"). When empty (default), no model is injected and Claude
// Code uses its own default.
func (c *ClaudeTool) SetModel(model string) {
	c.model = model
}

// GetContainerEnv implements ToolWithContainerEnv. It exposes the model and
// effort knobs as environment variables so they can be applied at the
// container level (see session setup), which makes them reach EVERY tool
// launch — including an external `coi container exec` — not just coi's own
// launcher and the in-container settings.json (#744). The same variables are
// also written into settings.json by GetSandboxSettings (which additionally
// carries the effort-lock/permission keys that are not env vars); setting them
// here as well is harmless (identical values) and gives a single, launcher- and
// settings.json-independent source of truth. Empty knobs contribute nothing, so
// Claude keeps its own defaults.
func (c *ClaudeTool) GetContainerEnv(_ string) map[string]string {
	env := map[string]string{}
	if c.model != "" {
		env["ANTHROPIC_MODEL"] = c.model
	}
	if c.effortLevel != "" {
		env["CLAUDE_CODE_EFFORT_LEVEL"] = c.effortLevel
	}
	return env
}

// BuildCommandLaunch implements ToolWithPrompt for Claude. It layers the
// launch dynamics onto the normal command: an optional system prompt via
// --append-system-prompt-file <file>, and the initial user prompt on stdin,
// which Claude Code reads as the prompt when no positional is given and then
// opens the terminal for the session. A positional starting with "-" is
// parsed as options, and one argv string is capped at 128 KiB, so neither
// prompt rides in argv. In print mode piped input follows the prompt (see
// stdinPrompt).
func (c *ClaudeTool) BuildCommandLaunch(spec LaunchSpec) ([]string, error) {
	cmd := c.BuildCommand(spec.SessionID, spec.Resume, spec.ResumeSessionID)
	// Resume-latest with no id: BuildCommand emits bare `claude --resume`, which opens Claude's
	// interactive session PICKER and hangs in a headless launch. A launch wants "resume the most
	// recent conversation" non-interactively, which for Claude is `--continue`. Rewrite it here so
	// only the launch path is affected - interactive `coi shell --resume` (via BuildCommand) keeps
	// the picker, which is the right behavior for an attached human (#754).
	if spec.Resume && spec.ResumeSessionID == "" {
		for i, arg := range cmd {
			if arg == "--resume" {
				cmd[i] = "--continue"
				break
			}
		}
	}
	// Headless print mode: run the prompt to completion and exit with a status
	// code instead of opening an interactive session (#701). Drop --verbose so
	// the fire-and-forget output stays clean for cron logs; -p keeps Claude's
	// default text output.
	if spec.Print {
		cmd = removeArg(cmd, "--verbose")
		cmd = append(cmd, "-p")
	}
	if spec.SystemPromptFile != "" {
		cmd = append(cmd, "--append-system-prompt-file", spec.SystemPromptFile)
	}
	if spec.PromptFile != "" && spec.Print {
		cmd = append(cmd, stdinPrompt(spec.PromptFile))
	} else if spec.PromptFile != "" {
		cmd = append(cmd, "<"+spec.PromptFile)
	}
	return cmd, nil
}

// stdinPrompt returns bash redirects that feed `claude -p` the file at path
// on stdin. The prompt file is opened on fd 3 by the launching shell BEFORE
// the agent starts (bash applies redirects left to right, and the process
// substitution sees the earlier `3<`), so the background reader reads an
// already-open descriptor and never reopens the path: `coi run` can delete
// the file the moment the agent exits without racing a reader that has not
// opened it yet, even an agent that exits without reading. `3<&-` keeps the
// descriptor out of the agent. Input piped into the caller follows after a
// newline when it starts within 3s: the wait and join claude -p applies to
// stdin next to a positional prompt.
func stdinPrompt(path string) string {
	return `3<` + path + ` < <(cat <&3; IFS= read -r -d '' -n 1 -t 3 c && { printf '\n%s' "$c"; cat; }) 3<&-`
}

// removeArg returns cmd with the first occurrence of arg removed. Used to drop
// flags that conflict with a launch variant (e.g. --verbose in print mode).
func removeArg(cmd []string, arg string) []string {
	for i, a := range cmd {
		if a == arg {
			return append(cmd[:i:i], cmd[i+1:]...)
		}
	}
	return cmd
}

// ToolWithModel is an optional interface for tools that support selecting a
// model (e.g., Claude via ANTHROPIC_MODEL).
type ToolWithModel interface {
	Tool
	// SetModel sets the model for the tool. The accepted values depend on the
	// tool (Claude accepts aliases like "opus" and full model IDs).
	SetModel(model string)
}

// ToolWithContainerEnv is an optional interface for tools that need extra
// environment variables set inside the container (e.g., to redirect session
// storage to the workspace mount so it persists across ephemeral sessions).
type ToolWithContainerEnv interface {
	Tool
	// GetContainerEnv returns environment variables to set when executing
	// the tool inside the container. workspacePath is the mount point
	// inside the container (e.g. "/workspace").
	GetContainerEnv(workspacePath string) map[string]string
}

// ToolWithContainerSessionDiscovery is an optional interface for tools whose
// sessions live in a store that only the tool can read in the container (e.g.
// opencode's SQLite DB under ~/.local/share/opencode), so DiscoverSessionID
// cannot find them in the saved state on the host. On resume coi runs
// SessionDiscoveryCommand in the container (with the tool's container env)
// and passes its stdout to SetSessionDiscoveryOutput; DiscoverSessionID then
// returns the session found there.
type ToolWithContainerSessionDiscovery interface {
	Tool
	// SessionDiscoveryCommand returns the argv that prints the latest session
	// of workspacePath (the mount point inside the container), or nil to skip
	// the lookup.
	SessionDiscoveryCommand(workspacePath string) []string
	// SetSessionDiscoveryOutput stores the session ID found in output.
	SetSessionDiscoveryOutput(output string)
}

// DataDir is a tool data directory inside the container that must outlive an
// ephemeral container but must NOT live in the workspace.
type DataDir struct {
	// Name is a short, stable, path-safe label ("share", "state") naming the
	// per-workspace host directory that backs this dir.
	Name string `toml:"name"`
	// HomeRelPath is the container path relative to the container user's home
	// (e.g. ".local/share/opencode").
	HomeRelPath string `toml:"path"`
	// FromWorkspace marks a dir that coi versions before #929 kept in the
	// workspace at <workspace>/<HomeRelPath>; that data is moved to the host
	// dir the first time the mount is added. Leave it false for any other dir,
	// or a project's own files at that path would be moved out of it.
	FromWorkspace bool `toml:"from_workspace"`
	// FromContainer marks a dir that older coi left unmounted in the container
	// (opencode2's plan dir in coi 0.16); a reused container's copy is moved
	// to the host dir before the mount hides it. Leave it false for a dir
	// another tool may own at that path, or its data would be taken over.
	FromContainer bool `toml:"from_container"`
}

// ToolWithDataDirs is an optional interface for tools whose runtime data (a
// session database, undo snapshots, ...) lives outside their config dir. coi
// mounts a per-workspace host directory (~/.coi/tool-data/<tool>/<hash>/<name>)
// over each one, so the data persists across ephemeral containers without
// sitting inside the workspace, where a tool that snapshots the work tree
// would end up snapshotting its own data (#929).
type ToolWithDataDirs interface {
	Tool
	DataDirs() []DataDir
}

// ToolWithMemoryPaths is an optional interface for tools that keep their
// conversation history and memory inside the container. [tool] memory =
// "fresh" removes these paths before a new session in a reused persistent
// container; everything else in the config dir (settings, credentials,
// plugins) stays.
type ToolWithMemoryPaths interface {
	Tool
	// MemoryPaths returns paths, relative to the config dir, that hold the
	// tool's memory of earlier sessions.
	MemoryPaths() []string
}

// ToolWithSkillsDir is an optional interface for tools that load agent
// skills (folders holding a SKILL.md) from a directory in the home dir.
// [tool] skills copies each listed folder there at launch.
type ToolWithSkillsDir interface {
	Tool
	// SkillsDir returns the skills directory, relative to the home dir.
	SkillsDir() string
}

// ToolWithSessionExcludes is an optional interface for tools whose config dir
// holds runtime files (e.g. a service password) that must not be saved with
// a session on the host.
type ToolWithSessionExcludes interface {
	Tool
	// SessionExcludedFiles returns paths, relative to the config dir, left
	// out of a saved session.
	SessionExcludedFiles() []string
}

// SetPermissionMode sets the permission mode for Claude Code.
// Valid values: "bypass" (default, all permissions auto-granted) or "interactive" (human-in-the-loop).
func (c *ClaudeTool) SetPermissionMode(mode string) {
	c.permissionMode = mode
}

// ToolWithBinary is an optional interface for tools whose executable can be
// replaced ([tool] binary), e.g. by a wrapper script.
type ToolWithBinary interface {
	Tool
	// SetBinary sets the executable launched for the tool ([tool] binary).
	// Empty keeps the tool's default executable name.
	SetBinary(path string)
}

// binarySafe is a single shell-safe command name or path: the launch command
// travels as a string through `tmux ... "bash -c '...'"`, so whitespace,
// quotes and shell metacharacters are not allowed, and a leading '-' would
// read as an option.
var binarySafe = regexp.MustCompile(`^[A-Za-z0-9_./][A-Za-z0-9._:/@+-]*$`)

// ValidateBinary returns an error when a [tool] binary value is not a single
// shell-safe command name or path. Empty is valid (setting unset).
func ValidateBinary(value string) error {
	if value == "" || binarySafe.MatchString(value) {
		return nil
	}
	return fmt.Errorf("[tool] binary %q must be a command name or path of letters, digits, or ._:/@+- (no whitespace, quotes or shell metacharacters)", value)
}

// ToolWithPermissionMode is an optional interface for tools that support
// configurable permission modes (e.g., bypass vs interactive).
type ToolWithPermissionMode interface {
	Tool
	// SetPermissionMode sets the permission mode for the tool.
	// Valid values: "bypass" (default) or "interactive" (human-in-the-loop).
	SetPermissionMode(mode string)
}

// ToolWithAutoContextFile is implemented by tools that auto-load context
// from a file (e.g., Claude's ~/.claude/CLAUDE.md). The setup flow writes
// sandbox context content to this file so the tool loads it at session start.
type ToolWithAutoContextFile interface {
	Tool
	// AutoContextFile returns the path relative to home dir where sandbox
	// context should be written for the tool to auto-load at session start.
	AutoContextFile() string
}

// ToolWithAutoContextPath is implemented by tools that reference the sandbox
// context file path in their config (e.g., OpenCode's instructions field).
// The setup flow calls SetAutoContextPath before config injection so the
// path appears in the tool's sandbox settings.
type ToolWithAutoContextPath interface {
	Tool
	// SetAutoContextPath sets the absolute path to the sandbox context file
	// so the tool can reference it in its configuration.
	SetAutoContextPath(path string)
}

// ToolWithPreLaunch is implemented by tools that need filesystem setup
// inside the container before the main command runs. Each returned entry
// is a separate argv slice executed via ExecArgs (no shell interpretation),
// eliminating shell injection risks.
type ToolWithPreLaunch interface {
	Tool
	// PreLaunch returns commands to execute inside the container before
	// the tool is launched. Each entry is a separate exec call.
	// Return nil if no pre-launch steps are needed.
	PreLaunch() [][]string
}

// PortInfo describes one container port published on the host.
type PortInfo struct {
	Name          string // "" for pool ports
	HostPort      int
	ContainerPort int
	Listen        string // host listen address ("", "127.0.0.1" and "0.0.0.0" mean localhost works)
	Pool          bool   // identity-mapped pool port (host == container number)
	EnvVar        string // COI_PORT_<NAME> for named entries, "" for pool
}

// MountInfo describes an extra directory mounted into the container.
type MountInfo struct {
	ContainerPath string
}

// ContextInfo provides dynamic information about the container environment
// for generating the sandbox context file (~/SANDBOX_CONTEXT.md).
type ContextInfo struct {
	WorkspacePath      string      // Mount point inside container (e.g., "/workspace")
	HomeDir            string      // Home directory inside container (e.g., "/home/code")
	Persistent         bool        // Whether the container persists between sessions
	MemoryCleared      bool        // [tool] memory = "fresh" removed the tool's memory in this reused container
	NetworkMode        string      // "restricted", "open", "allowlist", "learn", "none", or ""
	AllowedPorts       []int       // Egress destination-port allowlist (empty = all ports)
	DNSServers         []string    // Pinned DNS resolvers, :53 restricted to these (empty = unrestricted)
	AllowedDomains     []string    // Allowlist-mode reachable destinations (hostnames/IPs/CIDRs)
	SSHAgentForwarded  bool        // Whether host SSH agent is forwarded
	RunAsRoot          bool        // Whether the tool runs as root
	OSName             string      // OS name (e.g., "Ubuntu 22.04")
	Architecture       string      // CPU architecture (e.g., "amd64", "arm64")
	ProtectedPaths     []string    // Paths mounted read-only for security
	ProtectedBranches  []string    // [git] protected_branches: branches the agent must not commit to / push to (empty = guard off)
	GHCLIAuthenticated bool        // Whether GitHub CLI auth is available (GH_TOKEN or GITHUB_TOKEN forwarded)
	ForwardedEnvVars   []string    // Names of host environment variables forwarded into the container
	Timezone           string      // IANA timezone (e.g., "America/New_York"), empty = UTC
	ExtraMounts        []MountInfo // Additional mounted paths beyond workspace
	PublishedPorts     []PortInfo  // Container ports published on the host (#558)
	CPULimit           string      // e.g., "2" or "0-3", empty = unlimited
	MemoryLimit        string      // e.g., "2GiB", empty = unlimited
	MaxDuration        string      // e.g., "2h", empty = unlimited
	TmpMaxSize         string      // [limits.disk] tmp_max_size in effect, e.g. "4GiB"; "0" = off, empty = not reported
	TmpMaxAge          string      // [limits.disk] tmp_max_age in effect, e.g. "7d"; "0" = off, empty = not reported
	ToolName           string      // e.g., "claude", "aider"
	ContainerName      string      // Incus container name
	ProfileContext     string      // User-provided profile context content (from profile CONTEXT.md)
	// DockerUnavailable is set when [container] docker is off or
	// [security] reduce_kernel_surface is on, so the container has no
	// Docker/nesting support. The zero value (false) means Docker IS
	// available, preserving the historical default for callers that don't set
	// it. When true, the context tells the agent Docker is unavailable instead
	// of advertising Docker-in-Docker it cannot use.
	DockerUnavailable bool
	// SudoUnavailable is set when [security] passwordless_sudo is false: the
	// code user has no sudo, so the context must not promise root or apt.
	SudoUnavailable bool
}

// withDefaults fills the fields setup leaves zero-valued (OS name, architecture)
// with the same fallbacks the human-readable renderer uses, so the .md and .json
// context files can never disagree on them.
func (info ContextInfo) withDefaults() ContextInfo {
	if info.OSName == "" {
		info.OSName = "Ubuntu (container)"
	}
	if info.Architecture == "" {
		info.Architecture = runtime.GOARCH
	}
	return info
}

// portsEnforced / dnsEnforced / domainsEnforced report whether the corresponding
// egress control is actually installed by the firewall in the current mode, as
// opposed to merely being present in config. allowed_ports/dns_servers are inert
// in open mode (blanket accept), dns_servers is inert in allowlist mode (all DNS
// blocked), and allowed_domains only bites in allowlist mode. Both the .md and
// the .json gate on these so they never announce a cap the firewall never
// installed (which would read as "egress is filtered" when it is wide open).
func (info ContextInfo) portsEnforced() bool {
	return info.NetworkMode == "restricted" || info.NetworkMode == "allowlist" || info.NetworkMode == "none"
}

func (info ContextInfo) dnsEnforced() bool {
	return info.NetworkMode == "restricted"
}

func (info ContextInfo) domainsEnforced() bool {
	return info.NetworkMode == "allowlist"
}

// contextTemplateData holds the resolved values passed to the context file template.
type contextTemplateData struct {
	WorkspacePath         string
	HomeDir               string
	OSDesc                string
	ArchDesc              string
	PersistenceDesc       string
	NetworkDesc           string
	NetworkLimitation     string
	SSHDesc               string
	GitHubCLIDesc         string
	DockerDesc            string
	UserDesc              string
	SudoDesc              string
	ProtectedPaths        string
	ProtectedBranchesDesc string // e.g. "main, master"
	HasProtectedBranches  bool
	Persistent            bool
	MemoryCleared         bool // only set for a persistent container
	ForwardedEnvVars      string
	HasForwardedEnvVars   bool
	TimezoneDesc          string
	ExtraMounts           string // Comma-joined container paths
	HasExtraMounts        bool
	HasPorts              bool
	PoolPortsDesc         string // e.g. "23410, 23411, 23412" (identity-mapped)
	FirstPoolPort         string // first pool port, for the concrete usage example
	NamedPortsDesc        string // one line per named mapping
	ResourceLimits        string // e.g., "2 CPUs, 2GiB memory"
	HasResourceLimits     bool
	MaxDuration           string
	HasMaxDuration        bool
	TmpCleanup            string // e.g., "files unused for 7d are deleted; ..."
	ToolName              string
	ContainerName         string
	ProfileContext        string
	HasProfileContext     bool
	HasGitAuth            bool
	SSHAgentForwarded     bool
	GHCLIAuthenticated    bool
	DockerAvailable       bool
	SudoAvailable         bool
}

// RenderContextFileContent renders the embedded sandbox context template with
// dynamic environment info. This is tool-agnostic — the resulting file is
// placed at ~/SANDBOX_CONTEXT.md by setup and can be consumed by any AI tool.
func RenderContextFileContent(info ContextInfo) string {
	info = info.withDefaults()
	data := contextTemplateData{
		WorkspacePath:   info.WorkspacePath,
		HomeDir:         info.HomeDir,
		OSDesc:          info.OSName,
		ArchDesc:        info.Architecture,
		PersistenceDesc: "Ephemeral (destroyed after session ends)",
		Persistent:      info.Persistent,
		NetworkDesc:     "Unknown",
		SSHDesc:         "Not available",
		GitHubCLIDesc:   "Not authenticated",
		DockerDesc:      "Available (Docker-in-Docker)",
		DockerAvailable: !info.DockerUnavailable,
		UserDesc:        "Non-root user (code)",
		SudoDesc:        "Available via passwordless sudo",
		SudoAvailable:   !info.SudoUnavailable,
	}
	if info.DockerUnavailable {
		data.DockerDesc = "Not available (Docker/nesting is disabled for this session)"
	}

	if info.Persistent {
		data.PersistenceDesc = "Persistent (survives between sessions)"
		data.MemoryCleared = info.MemoryCleared
	}

	switch info.NetworkMode {
	case "restricted":
		data.NetworkDesc = "Restricted (internet allowed, local/private networks blocked)"
		data.NetworkLimitation = "Internet access is allowed, but connections to local/private networks are blocked by firewall rules"
	case "open":
		data.NetworkDesc = "Open (all network access allowed)"
	case "learn":
		data.NetworkDesc = "Learn (all network access allowed; each destination is recorded to suggest an allowlist)"
	case "allowlist":
		data.NetworkDesc = "Allowlist (only pre-approved domains allowed)"
		data.NetworkLimitation = "Only pre-approved domains are reachable; all other outbound connections and private networks are blocked"
	case "none":
		data.NetworkDesc = "None (no outbound network)"
		data.NetworkLimitation = "No outbound connections are allowed: the internet, private networks, the host and DNS are all blocked"
	case "":
		data.NetworkDesc = "Default (no explicit network policy)"
	}

	// Surface the fine-grained egress controls so the agent knows exactly what it
	// can and cannot reach and does not waste turns dialing blocked ports/resolvers.
	// Appended to NetworkLimitation, which the template renders only when non-empty.
	//
	// These are gated on the mode that actually ENFORCES them, not merely on the
	// config being present: allowed_ports/dns_servers are inert in open mode (which
	// installs a blanket accept), and dns_servers is inert in allowlist mode (which
	// blocks all DNS and is rejected at setup). Announcing a cap the firewall never
	// installed would tell the agent egress is filtered when it is wide open.
	var egress []string
	if info.portsEnforced() && len(info.AllowedPorts) > 0 {
		ports := make([]string, len(info.AllowedPorts))
		for i, p := range info.AllowedPorts {
			ports[i] = strconv.Itoa(p)
		}
		egress = append(egress, "outbound is restricted to destination port(s) "+strings.Join(ports, ", ")+
			" — all other ports are blocked (including on the local network), so services on non-listed ports are unreachable")
	}
	if info.dnsEnforced() && len(info.DNSServers) > 0 {
		egress = append(egress, "DNS is pinned to "+strings.Join(info.DNSServers, ", ")+
			" on port 53 — queries to any other resolver are blocked")
	}
	if info.domainsEnforced() && len(info.AllowedDomains) > 0 {
		egress = append(egress, "the only reachable outbound destinations are: "+strings.Join(info.AllowedDomains, ", "))
	}
	if len(egress) > 0 {
		joined := strings.Join(egress, "; ")
		if data.NetworkLimitation != "" {
			data.NetworkLimitation += ". Additionally, " + joined
		} else {
			data.NetworkLimitation = "Egress is filtered: " + joined
		}
		data.NetworkDesc += " — egress-filtered (see Limitations below)"
	}

	if info.SSHAgentForwarded {
		data.SSHDesc = "Forwarded from host (available via SSH_AUTH_SOCK)"
	}

	if info.GHCLIAuthenticated {
		data.GitHubCLIDesc = "Authenticated via forwarded token (gh CLI ready to use; note: token may have limited scope/permissions)"
	}

	// Git auth flags — the template renders conditional instructions based on these.
	if info.SSHAgentForwarded || info.GHCLIAuthenticated {
		data.HasGitAuth = true
		data.SSHAgentForwarded = info.SSHAgentForwarded
		data.GHCLIAuthenticated = info.GHCLIAuthenticated
	}

	if len(info.ForwardedEnvVars) > 0 {
		data.ForwardedEnvVars = strings.Join(info.ForwardedEnvVars, ", ")
		data.HasForwardedEnvVars = true
	}

	if info.SudoUnavailable {
		data.SudoDesc = "Not available (disabled for this session: no root, no system package installs; system packages come from the image or the profile's build scripts)"
	}
	if info.RunAsRoot {
		data.UserDesc = "Root user"
		data.SudoDesc = "Already running as root"
		data.SudoAvailable = true
	}

	if len(info.ProtectedPaths) > 0 {
		data.ProtectedPaths = strings.Join(info.ProtectedPaths, ", ")
	}

	if len(info.ProtectedBranches) > 0 {
		data.HasProtectedBranches = true
		data.ProtectedBranchesDesc = strings.Join(info.ProtectedBranches, ", ")
	}

	// Timezone
	data.TimezoneDesc = "UTC"
	if info.Timezone != "" {
		data.TimezoneDesc = info.Timezone
	}

	// Tool name
	data.ToolName = "AI coding tool"
	if info.ToolName != "" {
		data.ToolName = info.ToolName
	}

	// Container name
	data.ContainerName = info.ContainerName

	// Extra mounts
	if len(info.ExtraMounts) > 0 {
		paths := make([]string, len(info.ExtraMounts))
		for i, m := range info.ExtraMounts {
			paths[i] = m.ContainerPath
		}
		data.ExtraMounts = strings.Join(paths, ", ")
		data.HasExtraMounts = true
	}

	// Published ports (#558)
	if len(info.PublishedPorts) > 0 {
		data.HasPorts = true
		var pool []string
		var named []string
		for _, p := range info.PublishedPorts {
			if p.Pool {
				pool = append(pool, fmt.Sprintf("%d", p.HostPort))
			} else {
				// A pin to a specific non-loopback listen address is NOT
				// reachable via the host's localhost — name the real address.
				host := "localhost"
				if p.Listen != "" && p.Listen != "127.0.0.1" && p.Listen != "0.0.0.0" {
					host = p.Listen
				}
				named = append(named, fmt.Sprintf("- %s: bind container port %d — the user reaches it at http://%s:%d (%s=%d)",
					p.Name, p.ContainerPort, host, p.HostPort, p.EnvVar, p.HostPort))
			}
		}
		data.PoolPortsDesc = strings.Join(pool, ", ")
		data.NamedPortsDesc = strings.Join(named, "\n")
		if len(pool) > 0 {
			data.FirstPoolPort = pool[0]
		}
	}

	// Resource limits
	var limitParts []string
	if info.CPULimit != "" {
		limitParts = append(limitParts, info.CPULimit+" CPUs")
	}
	if info.MemoryLimit != "" {
		limitParts = append(limitParts, info.MemoryLimit+" memory")
	}
	if len(limitParts) > 0 {
		data.ResourceLimits = strings.Join(limitParts, ", ")
		data.HasResourceLimits = true
	}

	// Max duration
	if info.MaxDuration != "" {
		data.MaxDuration = info.MaxDuration
		data.HasMaxDuration = true
	}

	// /tmp cleanup
	var tmpParts []string
	if info.TmpMaxAge != "" && info.TmpMaxAge != "0" {
		tmpParts = append(tmpParts, "files unused for "+info.TmpMaxAge+" are deleted")
	}
	if info.TmpMaxSize != "" && info.TmpMaxSize != "0" {
		tmpParts = append(tmpParts, "once /tmp holds over "+info.TmpMaxSize+
			", the least recently used files are deleted (those used in the last hour are kept)")
	}
	data.TmpCleanup = strings.Join(tmpParts, "; ")

	// Profile context
	if info.ProfileContext != "" {
		data.ProfileContext = info.ProfileContext
		data.HasProfileContext = true
	}

	tmpl, err := template.New("context").Parse(sandboxContextTemplate)
	if err != nil {
		// Should never happen with an embedded template; return raw template as fallback.
		return sandboxContextTemplate
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return sandboxContextTemplate
	}

	return buf.String()
}

// sandboxContextSchemaVersion is the version of the SANDBOX_CONTEXT.json schema.
// Bump it on any backwards-incompatible change so programmatic consumers can
// gate on it.
const sandboxContextSchemaVersion = 1

// SandboxContextJSON is the machine-readable form of the sandbox context,
// written to ~/SANDBOX_CONTEXT.json next to the human-readable .md (#705). It is
// a STABLE PUBLIC CONTRACT — deliberately decoupled from the internal
// ContextInfo struct so that renaming/reshaping internals never silently
// changes what external nodes parse. Change it only with a SchemaVersion bump.
type SandboxContextJSON struct {
	SchemaVersion int `json:"schema_version"`

	ContainerName string `json:"container_name"`
	ToolName      string `json:"tool_name"`
	WorkspacePath string `json:"workspace_path"`
	HomeDir       string `json:"home_dir"`
	OS            string `json:"os"`
	Architecture  string `json:"architecture"`
	Timezone      string `json:"timezone,omitempty"`
	Persistent    bool   `json:"persistent"`
	RunAsRoot     bool   `json:"run_as_root"`

	Network SandboxNetworkJSON `json:"network"`

	SSHAgentForwarded  bool              `json:"ssh_agent_forwarded"`
	GHCLIAuthenticated bool              `json:"gh_cli_authenticated"`
	DockerAvailable    bool              `json:"docker_available"`
	SudoAvailable      bool              `json:"sudo_available"` // false: [security] passwordless_sudo is off (true when running as root)
	ForwardedEnvVars   []string          `json:"forwarded_env_vars"`
	ProtectedPaths     []string          `json:"protected_paths"`
	ProtectedBranches  []string          `json:"protected_branches"`
	ExtraMounts        []string          `json:"extra_mounts"` // container paths
	PublishedPorts     []SandboxPortJSON `json:"published_ports"`

	Limits SandboxLimitsJSON `json:"limits"`
	// ProfileContext (the profile CONTEXT.md prose) is intentionally NOT included:
	// it is a free-text markdown blob for the human .md / tool auto-context, not
	// structured data a programmatic consumer needs.
}

// SandboxNetworkJSON carries the EFFECTIVE egress posture, matching what the .md
// tells the agent. A field is populated only in the mode that actually enforces
// it — allowed_ports in restricted/allowlist, dns_servers in restricted,
// allowed_domains in allowlist (none mode clears both lists) — so an empty array means "not enforced" (e.g. in
// open mode all ports are reachable regardless of a configured allowed_ports).
// This avoids a consumer misreading an inert config value as an installed cap.
type SandboxNetworkJSON struct {
	Mode           string   `json:"mode"` // restricted | open | allowlist | learn | none | ""
	AllowedPorts   []int    `json:"allowed_ports"`
	DNSServers     []string `json:"dns_servers"`
	AllowedDomains []string `json:"allowed_domains"`
}

// SandboxPortJSON is one container port published on the host.
type SandboxPortJSON struct {
	Name          string `json:"name,omitempty"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Listen        string `json:"listen,omitempty"`
	Pool          bool   `json:"pool"`
	EnvVar        string `json:"env_var,omitempty"`
}

// SandboxLimitsJSON carries the resource limits ("" = unlimited).
type SandboxLimitsJSON struct {
	CPU         string `json:"cpu,omitempty"`
	Memory      string `json:"memory,omitempty"`
	MaxDuration string `json:"max_duration,omitempty"`
}

// RenderContextFileJSON serializes a ContextInfo to the SANDBOX_CONTEXT.json
// contract. Tool-agnostic, like RenderContextFileContent; the result is written
// to ~/SANDBOX_CONTEXT.json by setup. List fields are emitted as [] (never null)
// so consumers never special-case a missing array. No timestamp is included, so
// the output is deterministic and does not churn on persistent-container reuse.
func RenderContextFileJSON(info ContextInfo) (string, error) {
	info = info.withDefaults()

	mounts := make([]string, 0, len(info.ExtraMounts))
	for _, m := range info.ExtraMounts {
		mounts = append(mounts, m.ContainerPath)
	}

	ports := make([]SandboxPortJSON, 0, len(info.PublishedPorts))
	for _, p := range info.PublishedPorts {
		// PortInfo and SandboxPortJSON share identical fields (tags aside), so a
		// direct conversion copies them; if the two ever diverge this stops
		// compiling, forcing an explicit mapping rather than a silent mismatch.
		ports = append(ports, SandboxPortJSON(p))
	}

	out := SandboxContextJSON{
		SchemaVersion: sandboxContextSchemaVersion,
		ContainerName: info.ContainerName,
		ToolName:      info.ToolName,
		WorkspacePath: info.WorkspacePath,
		HomeDir:       info.HomeDir,
		OS:            info.OSName,
		Architecture:  info.Architecture,
		Timezone:      info.Timezone,
		Persistent:    info.Persistent,
		RunAsRoot:     info.RunAsRoot,
		Network: SandboxNetworkJSON{
			Mode:           info.NetworkMode,
			AllowedPorts:   effectiveInts(info.portsEnforced(), info.AllowedPorts),
			DNSServers:     effectiveStrings(info.dnsEnforced(), info.DNSServers),
			AllowedDomains: effectiveStrings(info.domainsEnforced(), info.AllowedDomains),
		},
		SSHAgentForwarded:  info.SSHAgentForwarded,
		GHCLIAuthenticated: info.GHCLIAuthenticated,
		DockerAvailable:    !info.DockerUnavailable,
		SudoAvailable:      info.RunAsRoot || !info.SudoUnavailable,
		ProtectedBranches:  nonNilStrings(info.ProtectedBranches),
		ForwardedEnvVars:   nonNilStrings(info.ForwardedEnvVars),
		ProtectedPaths:     nonNilStrings(info.ProtectedPaths),
		ExtraMounts:        mounts,
		PublishedPorts:     ports,
		Limits: SandboxLimitsJSON{
			CPU:         info.CPULimit,
			Memory:      info.MemoryLimit,
			MaxDuration: info.MaxDuration,
		},
	}

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal sandbox context JSON: %w", err)
	}
	return string(b) + "\n", nil
}

// nonNilStrings / nonNilInts return an empty (non-nil) slice for a nil input so
// the field marshals as [] rather than null.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilInts(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}

// effectiveStrings / effectiveInts return the configured slice only when the
// control is actually enforced in the current mode; otherwise an empty [] — so
// the JSON never reports an inert config value as an installed egress cap.
func effectiveStrings(enforced bool, s []string) []string {
	if !enforced {
		return []string{}
	}
	return nonNilStrings(s)
}

func effectiveInts(enforced bool, s []int) []int {
	if !enforced {
		return []int{}
	}
	return nonNilInts(s)
}
