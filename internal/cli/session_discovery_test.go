package cli

import (
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
)

// fakeDiscoveryManager records the one ExecArgsCapture call the in-container
// session lookup makes; every other method panics via the nil embed.
type fakeDiscoveryManager struct {
	container.ContainerManager

	out   string
	err   error
	calls int
	argv  []string
	opts  container.ExecCommandOptions

	// execCommands records ExecCommand calls (the tmux prep script, followed
	// by its stdin); each one reports a newly created tmux session, followed
	// by prepOut.
	execCommands []string
	prepOut      string

	// execArgs records the last ExecArgs call (the tmux attach).
	execArgs     []string
	execArgsOpts container.ExecCommandOptions
}

func (f *fakeDiscoveryManager) ExecArgs(argv []string, opts container.ExecCommandOptions) error {
	f.execArgs, f.execArgsOpts = argv, opts
	return nil
}

func (f *fakeDiscoveryManager) ExecCommand(cmd string, opts container.ExecCommandOptions) (string, error) {
	if opts.Stdin != nil {
		in, err := io.ReadAll(opts.Stdin)
		if err != nil {
			return "", err
		}
		cmd += string(in)
	}
	f.execCommands = append(f.execCommands, cmd)
	return tmuxPrepCreated + "\n" + f.prepOut, nil
}

func (f *fakeDiscoveryManager) ExecArgsCapture(argv []string, opts container.ExecCommandOptions) (string, error) {
	f.calls++
	// Clone Env: the caller keeps mutating its map after the lookup.
	f.argv, f.opts = argv, opts
	f.opts.Env = maps.Clone(opts.Env)
	return f.out, f.err
}

func TestDiscoverContainerSession_ResumesDiscoveredOpencodeSession(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	mgr := &fakeDiscoveryManager{out: `[{"id":"ses_abc123"}]`}
	oc := tool.NewOpencode()
	env := map[string]string{"HOME": "/home/code"}

	discoverContainerSession(mgr, oc, true, "/workspace", container.ExecCommandOptions{Cwd: "/workspace", Env: env})

	if mgr.calls != 1 {
		t.Fatalf("ExecArgsCapture calls = %d, want 1", mgr.calls)
	}
	if mgr.argv[0] != "timeout" || mgr.argv[2] != "opencode" || mgr.argv[3] != "db" {
		t.Errorf("argv = %q, want timeout N opencode db ...", mgr.argv)
	}
	if mgr.opts.Env["HOME"] != "/home/code" {
		t.Errorf("lookup env = %v, want the launch env's HOME", mgr.opts.Env)
	}
	if got := buildCLICommand("coi-id", true, false, t.TempDir(), "coi-id", "/workspace", oc); got != "opencode --auto --session ses_abc123" {
		t.Errorf("buildCLICommand() = %q, want %q", got, "opencode --auto --session ses_abc123")
	}
}

func TestDiscoverContainerSession_FallsBackToContinue(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	for name, mgr := range map[string]*fakeDiscoveryManager{
		"no session":    {out: "[]"},
		"lookup failed": {out: `[{"id":"ses_abc123"}]`, err: errors.New("exit status 124")},
	} {
		t.Run(name, func(t *testing.T) {
			oc := tool.NewOpencode()
			discoverContainerSession(mgr, oc, true, "/workspace", container.ExecCommandOptions{})
			if got := buildCLICommand("coi-id", true, false, t.TempDir(), "coi-id", "/workspace", oc); got != "opencode --auto --continue" {
				t.Errorf("buildCLICommand() = %q, want %q", got, "opencode --auto --continue")
			}
		})
	}
}

func TestDiscoverContainerSession_Skipped(t *testing.T) {
	tests := []struct {
		name   string
		tool   tool.Tool
		resume bool
		dummy  string
	}{
		{"not resuming", tool.NewOpencode(), false, ""},
		{"dummy mode", tool.NewOpencode(), true, "1"},
		{"tool without container discovery", tool.NewClaude(), true, ""},
		{"opencode2", tool.NewOpencode2(), true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COI_USE_DUMMY", tt.dummy)
			mgr := &fakeDiscoveryManager{out: `[{"id":"ses_abc123"}]`}
			discoverContainerSession(mgr, tt.tool, tt.resume, "/workspace", container.ExecCommandOptions{})
			if mgr.calls != 0 {
				t.Errorf("ExecArgsCapture calls = %d, want 0", mgr.calls)
			}
		})
	}
}

// The launch paths must run the lookup with the launch env before they
// build the command, so a resume reaches opencode as --session <id>.
func TestPrepareLaunch_ResumesDiscoveredOpencodeSession(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	for _, mode := range []string{"direct", "tmux"} {
		t.Run(mode, func(t *testing.T) {
			mgr := &fakeDiscoveryManager{out: `[{"id":"ses_abc123"}]`}
			a := &App{cfg: &config.Config{}}
			result := &session.SetupResult{ContainerName: "coi-test-1", Manager: mgr, ContainerWorkspacePath: "/workspace"}
			env := map[string]string{"HOME": "/home/code"}
			uid := 1000
			oc := tool.NewOpencode()

			var cmd string
			if mode == "direct" {
				d, err := a.prepareDirect(result, env, &uid, "coi-id", true, false, t.TempDir(), "coi-id", oc)
				if err != nil {
					t.Fatalf("prepareDirect() error = %v", err)
				}
				cmd = d.cmd
			} else {
				l, err := a.prepareTmux(result, env, &uid, "coi-id", true, false, false, t.TempDir(), "coi-id", oc)
				if err != nil {
					t.Fatalf("prepareTmux() error = %v", err)
				}
				cmd = l.cliCmd
				if len(mgr.execCommands) != 1 || !strings.Contains(mgr.execCommands[0], "opencode --auto --session ses_abc123") {
					t.Errorf("tmux session command = %q, want it to launch opencode --auto --session ses_abc123", mgr.execCommands)
				}
			}

			if want := guardToolInstalled("opencode", "opencode --auto --session ses_abc123"); cmd != want {
				t.Errorf("launch command = %q, want %q", cmd, want)
			}
			if mgr.calls != 1 {
				t.Fatalf("lookup calls = %d, want 1", mgr.calls)
			}
			if got := mgr.opts.Env["HOME"]; got != "/home/code" {
				t.Errorf("lookup HOME = %q, want %q", got, "/home/code")
			}
			if mgr.opts.Cwd != "/workspace" || mgr.opts.User == nil || *mgr.opts.User != uid {
				t.Errorf("lookup cwd/user = %q/%v, want /workspace as uid %d", mgr.opts.Cwd, mgr.opts.User, uid)
			}
		})
	}
}

// The launch paths discover against the container's own workspace path: a
// session saved with the workspace mounted at its host path resumes from the
// projects directory of that path. A launch that looked in /workspace would
// find nothing and start fresh.
func TestPrepareLaunch_ClaudeResumeFromHostPathProject(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	const id = "00000000-0000-0000-0000-000000000001"
	message := `{"type":"user","timestamp":"2026-12-10T10:00:00.000Z","message":{"content":"x"}}` + "\n"
	want := guardToolInstalled("claude", "claude --verbose --permission-mode bypassPermissions --resume "+id)
	for _, mode := range []string{"direct", "tmux"} {
		t.Run(mode, func(t *testing.T) {
			mgr := &fakeDiscoveryManager{}
			a := &App{cfg: &config.Config{}}
			result := &session.SetupResult{ContainerName: "coi-test-1", Manager: mgr, ContainerWorkspacePath: "/home/code/proj"}
			env := map[string]string{"HOME": "/home/code"}
			uid := 1000
			cl := tool.NewClaude()
			sessions := t.TempDir()
			saveClaudeTranscript(t, sessions, "coi-id", "-home-code-proj", message)

			if mode == "direct" {
				d, err := a.prepareDirect(result, env, &uid, "coi-id", true, false, sessions, "coi-id", cl)
				if err != nil {
					t.Fatalf("prepareDirect() error = %v", err)
				}
				if d.cmd != want {
					t.Errorf("launch command = %q, want %q", d.cmd, want)
				}
			} else {
				l, err := a.prepareTmux(result, env, &uid, "coi-id", true, false, false, sessions, "coi-id", cl)
				if err != nil {
					t.Fatalf("prepareTmux() error = %v", err)
				}
				if l.cliCmd != want {
					t.Errorf("launch command = %q, want %q", l.cliCmd, want)
				}
				if len(mgr.execCommands) != 1 || !strings.Contains(mgr.execCommands[0], "claude --verbose --permission-mode bypassPermissions --resume "+id) {
					t.Errorf("tmux session command = %q, want it to launch claude --resume %s", mgr.execCommands, id)
				}
			}
		})
	}
}

func TestPrepareLaunch_NewSessionSkipsLookup(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	mgr := &fakeDiscoveryManager{out: `[{"id":"ses_abc123"}]`}
	a := &App{cfg: &config.Config{}}
	result := &session.SetupResult{ContainerName: "coi-test-1", Manager: mgr}
	uid := 1000

	d, err := a.prepareDirect(result, map[string]string{}, &uid, "coi-id", false, false, t.TempDir(), "", tool.NewOpencode())
	if err != nil {
		t.Fatalf("prepareDirect() error = %v", err)
	}
	if want := guardToolInstalled("opencode", "opencode --auto"); d.cmd != want || mgr.calls != 0 {
		t.Errorf("launch command = %q with %d lookups, want %q with none", d.cmd, mgr.calls, want)
	}
}

// ExecScript records the script like ExecCommand: a guest script travels on
// stdin, the tests inspect the same text.
func (f *fakeDiscoveryManager) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	return f.ExecCommand(script, opts)
}

// A conversation file left under a name that is not a UUID is not resumed by
// ID: the name would go unquoted into the launch command.
func TestBuildCLICommand_ClaudeResumeTakesOnlyUUIDTranscripts(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	const valid = "00000000-0000-0000-0000-000000000001"
	const base = "claude --verbose --permission-mode bypassPermissions --resume"
	message := `{"type":"user","timestamp":"2026-12-10T10:00:00.000Z","message":{"content":"x"}}` + "\n"
	cl := tool.NewClaude()

	saved := func(t *testing.T, names ...string) string {
		t.Helper()
		sessions := t.TempDir()
		projects := filepath.Join(sessions, "coi-id", cl.ConfigDirName(), "projects", "-workspace")
		if err := os.MkdirAll(projects, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(projects, n+".jsonl"), []byte(message), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return sessions
	}

	odd := "x; echo MARK > marker; true"
	if got := buildCLICommand("new-id", true, false, saved(t, odd), "coi-id", "/workspace", cl); got != base {
		t.Errorf("only an odd-named transcript: %q, want %q", got, base)
	}
	if got := buildCLICommand("new-id", true, false, saved(t, odd, valid), "coi-id", "/workspace", cl); got != base+" "+valid {
		t.Errorf("odd and valid transcripts: %q, want %q", got, base+" "+valid)
	}
}

// A session saved with the workspace mounted at its host path
// (preserve_workspace_path, a linked worktree) resumes from the projects
// directory of that path; from /workspace its conversation is not found.
func TestBuildCLICommand_ClaudeResumeFromHostPathProject(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	const id = "00000000-0000-0000-0000-000000000001"
	message := `{"type":"user","timestamp":"2026-12-10T10:00:00.000Z","message":{"content":"x"}}` + "\n"
	cl := tool.NewClaude()
	sessions := t.TempDir()
	saveClaudeTranscript(t, sessions, "coi-id", "-home-code-proj", message)
	if got := buildCLICommand("new-id", true, false, sessions, "coi-id", "/home/code/proj", cl); got != "claude --verbose --permission-mode bypassPermissions --resume "+id {
		t.Errorf("host-path launch: %q, want the resume of %s", got, id)
	}
	if got := buildCLICommand("new-id", true, false, sessions, "coi-id", "/workspace", cl); got != "claude --verbose --permission-mode bypassPermissions --resume" {
		t.Errorf("/workspace launch: %q, want no id", got)
	}
}
