package session

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

func mustTool(t *testing.T, name string) tool.Tool {
	t.Helper()
	ti, err := tool.Get(name)
	if err != nil {
		t.Fatalf("tool.Get(%q): %v", name, err)
	}
	return ti
}

func TestClearToolMemory_RemovesOnlyMemoryPaths(t *testing.T) {
	ti := mustTool(t, "claude")
	m := &memoryManager{}
	if cleared, err := clearToolMemory(m, "/home/code", ti, func(string) {}); err != nil || !cleared {
		t.Fatalf("clearToolMemory = %v, %v; want true, nil", cleared, err)
	}
	if len(m.execs) != 1 {
		t.Fatalf("want one exec, got %d: %q", len(m.execs), m.execs)
	}
	cmd := m.execs[0]
	if !strings.HasPrefix(cmd, "rm -rf -- ") {
		t.Errorf("want an rm -rf command, got %q", cmd)
	}
	for _, p := range ti.(tool.ToolWithMemoryPaths).MemoryPaths() {
		if !strings.Contains(cmd, " /home/code/.claude/"+p) {
			t.Errorf("command must remove %q: %q", p, cmd)
		}
	}
	tcf := ti.(tool.ToolWithConfigDirFiles)
	for _, keep := range append(tcf.EssentialConfigFiles(), tcf.SandboxSettingsFileName()) {
		if strings.Contains(cmd, "/.claude/"+keep+" ") || strings.HasSuffix(cmd, "/.claude/"+keep) {
			t.Errorf("command must keep %q: %q", keep, cmd)
		}
	}
	if strings.Contains(cmd, tcf.StateConfigFileName()) {
		t.Errorf("command must keep the state file %q: %q", tcf.StateConfigFileName(), cmd)
	}
	if u := m.users[0]; u == nil || *u != container.CodeUID {
		t.Errorf("must run as the code user (uid %d), got %v", container.CodeUID, u)
	}
}

func TestClearToolMemory_RootHomeRunsAsRoot(t *testing.T) {
	m := &memoryManager{}
	if _, err := clearToolMemory(m, "/root", mustTool(t, "codex"), func(string) {}); err != nil {
		t.Fatalf("clearToolMemory: %v", err)
	}
	if len(m.execs) != 1 || !strings.Contains(m.execs[0], " /root/.codex/sessions") {
		t.Fatalf("want codex sessions removed under /root, got %q", m.execs)
	}
	if u := m.users[0]; u == nil || *u != 0 {
		t.Errorf("want uid 0 for /root, got %v", u)
	}
}

func TestClearToolMemory_ToolWithoutMemoryPathsIsNoop(t *testing.T) {
	m := &memoryManager{}
	if cleared, err := clearToolMemory(m, "/home/code", mustTool(t, "pi"), func(string) {}); err != nil || cleared {
		t.Fatalf("clearToolMemory = %v, %v; want false, nil", cleared, err)
	}
	if len(m.execs) != 0 {
		t.Errorf("want no exec for a tool without memory paths, got %q", m.execs)
	}
}

func TestClearToolMemory_ExecErrorFails(t *testing.T) {
	m := &memoryManager{err: errors.New("exit status 1")}
	cleared, err := clearToolMemory(m, "/home/code", mustTool(t, "claude"), func(string) {})
	if cleared || err == nil || !strings.Contains(err.Error(), "failed to clear claude memory") {
		t.Fatalf("want a clear-memory error, got %v", err)
	}
}

// memoryManager is a ContainerManager fake: ExecCommand records the command
// and user and answers probe and err; pushes and chowns are recorded.
type memoryManager struct {
	container.ContainerManager
	probe    string
	err      error
	memProbe string // answer for the memory-newer probe (a find command)
	memErr   error  // returned by the memory-newer probe instead
	execs    []string
	users    []*int
	pushed   []string
	chowns   []string
	log      []string // execs and pushes in call order
	failAt   string   // a push to this dest fails
	healErr  error    // returned by an exec holding a heal command
}

func (m *memoryManager) ExecCommand(cmd string, opts container.ExecCommandOptions) (string, error) {
	m.execs = append(m.execs, cmd)
	m.users = append(m.users, opts.User)
	m.log = append(m.log, cmd)
	if strings.Contains(cmd, "newermt") {
		if m.memErr != nil {
			return "", m.memErr
		}
		if m.memProbe != "" {
			return m.memProbe, nil
		}
	}
	heals := healPaths(cmd)
	m.chowns = append(m.chowns, heals...)
	if m.healErr != nil && len(heals) > 0 {
		return "", m.healErr
	}
	return m.probe, m.err
}

// healPaths returns the path of each heal command (healExistingCmd) in cmd,
// which stands for a chown of that path; one exec can join several.
func healPaths(cmd string) []string {
	var paths []string
	for rest := cmd; ; {
		var ok bool
		if _, rest, ok = strings.Cut(rest, "export COI_P='"); !ok {
			return paths
		}
		path, _, _ := strings.Cut(rest, "'")
		paths = append(paths, path)
	}
}

func (m *memoryManager) PushDirectoryWithOwner(src, dest string, uid, gid int, skip []string) error {
	pushed := fmt.Sprintf("dir %s -> %s %d:%d", filepath.Base(src), dest, uid, gid)
	if len(skip) > 0 {
		pushed += fmt.Sprintf(" skip %q", skip)
	}
	m.pushed = append(m.pushed, pushed)
	m.log = append(m.log, "push "+dest)
	return nil
}

func (m *memoryManager) PushFileWithOwner(src, dest string, uid, gid int, mode string) error {
	m.pushed = append(m.pushed, fmt.Sprintf("file %s -> %s %d:%d %s", filepath.Base(src), dest, uid, gid, mode))
	m.log = append(m.log, "push "+dest)
	if dest == m.failAt {
		return errors.New("push failed")
	}
	return nil
}

// PullDirectory stands for the save's config dir pull: it just makes the
// staging dir, enough for saveSessionData to swap it in.
func (m *memoryManager) PullDirectory(src, dest string) error {
	m.log = append(m.log, "pull "+src)
	return os.MkdirAll(dest, 0o755)
}

func TestToolSessionLive(t *testing.T) {
	ti := mustTool(t, "claude")
	cases := []struct {
		probe string
		err   error
		want  bool
	}{
		{"idle\n", nil, false},
		{"live\n", nil, true},
		{"", errors.New("exit status 1"), true},
	}
	for _, c := range cases {
		m := &memoryManager{probe: c.probe, err: c.err}
		if got := toolSessionLive(m, "coi-abc-1", "/home/code", ti); got != c.want {
			t.Errorf("probe %q err %v: live = %v, want %v", c.probe, c.err, got, c.want)
		}
		if len(m.execs) != 1 || !strings.Contains(m.execs[0], "tmux has-session -t =coi-coi-abc-1") ||
			!strings.Contains(m.execs[0], "pgrep -x claude") {
			t.Errorf("probe must check coi's tmux session and the tool process: %q", m.execs)
		}
		// tmux keeps one socket per uid: root would not see the code
		// user's session.
		if u := m.users[0]; u == nil || *u != container.CodeUID {
			t.Errorf("probe must run as the code user (uid %d), got %v", container.CodeUID, u)
		}
	}

	m := &memoryManager{}
	toolSessionLive(m, "coi-abc-1", "/root", ti)
	if u := m.users[0]; u == nil || *u != 0 {
		t.Errorf("probe for a /root home must run as root, got %v", u)
	}
}

func TestSetupStateFreshMemory(t *testing.T) {
	claude := mustTool(t, "claude")
	cases := []struct {
		name       string
		restarted  bool
		skipLaunch bool
		persistent bool
		fresh      bool
		named      string
		probe      string
		ti         tool.Tool
		want       bool
	}{
		{"restarted and fresh", true, true, true, true, "", "live", claude, true},
		{"running, no live tool (plain exit)", false, true, true, true, "", "idle", claude, true},
		{"running with a live tool", false, true, true, true, "", "live", claude, false},
		{"restarted, keep", true, true, true, false, "", "idle", claude, false},
		{"new container", false, false, true, true, "", "idle", claude, false},
		{"not persistent (running resume)", false, true, false, true, "", "idle", claude, false},
		{"explicit --container", false, true, true, true, "coi-x-1", "idle", claude, false},
		{"no tool", true, true, true, true, "", "idle", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &memoryManager{probe: c.probe}
			st := &setupState{
				restarted:  c.restarted,
				skipLaunch: c.skipLaunch,
				result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m},
			}
			st.opts.FreshToolMemory = c.fresh
			st.opts.Persistent = c.persistent
			st.opts.ContainerName = c.named
			st.opts.Tool = c.ti
			if got := st.freshMemory(); got != c.want {
				t.Errorf("freshMemory() = %v, want %v", got, c.want)
			}
			st.freshMemory()
			if len(m.execs) > 1 {
				t.Errorf("the probe must run at most once, ran %d times", len(m.execs))
			}
		})
	}
}

// Resume on a reused container puts back only the memory paths: later
// settings, plugins and skills in the container stay.
func TestRestoreToolMemory_PushesOnlyMemoryPaths(t *testing.T) {
	sessions := t.TempDir()
	saved := filepath.Join(sessions, "s1", ".claude")
	for _, d := range []string{"projects/-workspace", "plugins", "skills"} {
		if err := os.MkdirAll(filepath.Join(saved, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"history.jsonl", "settings.json", "CLAUDE.md"} {
		if err := os.WriteFile(filepath.Join(saved, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := &memoryManager{}
	if err := restoreToolMemory(m, "s1", "/home/code", sessions, mustTool(t, "claude"), func(string) {}); err != nil {
		t.Fatalf("restoreToolMemory: %v", err)
	}
	want := []string{
		"dir projects -> /home/code/.claude/projects 1000:1000",
		"file history.jsonl -> /home/code/.claude/history.jsonl 1000:1000 0600",
	}
	if !reflect.DeepEqual(m.pushed, want) {
		t.Errorf("pushed = %q, want %q", m.pushed, want)
	}
	if !reflect.DeepEqual(m.chowns, []string{"/home/code/.claude/projects", "/home/code/.claude/history.jsonl"}) {
		t.Errorf("chowns = %q", m.chowns)
	}
	if len(m.execs) != 2 {
		t.Errorf("want the mount read and one ownership fix for all paths, got %d execs: %q", len(m.execs), m.execs)
	}
}

// Under /root the restored memory is root's, never the host user's: a host
// UID outside the container's ID range cannot own a file there.
func TestRestoreToolMemory_RootHomeOwnedByRoot(t *testing.T) {
	sessions := t.TempDir()
	saved := filepath.Join(sessions, "s1", ".claude")
	if err := os.MkdirAll(filepath.Join(saved, "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(saved, "history.jsonl"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &memoryManager{}
	if err := restoreToolMemory(m, "s1", "/root", sessions, mustTool(t, "claude"), func(string) {}); err != nil {
		t.Fatalf("restoreToolMemory: %v", err)
	}
	want := []string{
		"dir projects -> /root/.claude/projects 0:0",
		"file history.jsonl -> /root/.claude/history.jsonl 0:0 0600",
	}
	if !reflect.DeepEqual(m.pushed, want) {
		t.Errorf("pushed = %q, want %q", m.pushed, want)
	}
	if len(m.chowns) != 0 {
		t.Errorf("chowns = %q, want none under /root", m.chowns)
	}
}

// After a failed push no later path is pushed, and a failed ownership fix of
// the earlier paths does not hide the push error.
func TestRestoreToolMemory_FailedPushStopsAndKeepsPushError(t *testing.T) {
	sessions := t.TempDir()
	saved := filepath.Join(sessions, "s1", ".claude")
	for _, d := range []string{"projects", "todos"} {
		if err := os.MkdirAll(filepath.Join(saved, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(saved, "history.jsonl"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &memoryManager{failAt: "/home/code/.claude/history.jsonl", healErr: errors.New("chown failed")}
	err := restoreToolMemory(m, "s1", "/home/code", sessions, mustTool(t, "claude"), func(string) {})
	if err == nil || !strings.Contains(err.Error(), "failed to restore history.jsonl: push failed") {
		t.Fatalf("want the push error, got %v", err)
	}
	for _, p := range m.pushed {
		if strings.Contains(p, "/todos") {
			t.Errorf("a path after the failed push was pushed: %q", m.pushed)
		}
	}
	if !reflect.DeepEqual(m.chowns, []string{"/home/code/.claude/projects"}) {
		t.Errorf("chowns = %q, want the ownership fix of the path pushed before the failure", m.chowns)
	}
}

func TestRestoreToolMemory_MissingSessionFails(t *testing.T) {
	err := restoreToolMemory(&memoryManager{}, "gone", "/home/code", t.TempDir(), mustTool(t, "claude"), func(string) {})
	if err == nil || !strings.Contains(err.Error(), "no saved session data found for gone") {
		t.Fatalf("want a missing-session error, got %v", err)
	}
}

// A declared tool without memory_paths has no memory to restore, so a resume
// whose saved session holds no config dir is not an error.
func TestRestoreToolMemory_NoMemoryPathsSkips(t *testing.T) {
	declared := tool.NewDeclared(&tool.Definition{Name: "aider", Binary: "aider", ConfigDir: ".aider"})
	if err := restoreToolMemory(&memoryManager{}, "gone", "/home/code", t.TempDir(), declared, func(string) {}); err != nil {
		t.Fatalf("restoreToolMemory = %v, want nil for a tool without memory paths", err)
	}
}

// A fresh resume on a reused container first removes whatever memory the
// container holds (a later session's), then pushes back the resumed
// session's: without the removal the resumed session would also see the
// later session's history.
func TestPhaseResumeRestore_FreshClearsBeforeRestore(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	m := &memoryManager{probe: "idle", memProbe: "older"}
	st := &setupState{
		skipLaunch: true,
		result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"},
	}
	st.opts.FreshToolMemory = true
	st.opts.Persistent = true
	st.opts.Tool = mustTool(t, "claude")
	st.opts.ResumeFromID = "s1"
	st.opts.SessionsDir = sessions
	st.opts.Logger = func(string) {}

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	rm, push := -1, -1
	for i, e := range m.log {
		if rm < 0 && strings.HasPrefix(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
			rm = i
		}
		if push < 0 && e == "push /home/code/.claude/projects" {
			push = i
		}
	}
	if rm < 0 || push < 0 || rm > push {
		t.Errorf("want the memory removed, then the saved projects/ pushed; calls: %q", m.log)
	}
}

// A save that holds only a later memory path (claude's history.jsonl, not
// its first path projects/) is saved memory too: the check must find it and
// the resume must clear the container and restore it.
func TestPhaseResumeRestore_FreshRestoresLaterPathOnly(t *testing.T) {
	sessions := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sessions, "s1", ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessions, "s1", ".claude", "history.jsonl"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	md := fmt.Sprintf(`{"session_id": "s1", "container_name": "coi-abc-1", "saved_at": %q}`, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	if err := os.WriteFile(filepath.Join(sessions, "s1", "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &memoryManager{probe: "idle", memProbe: "older"}
	st := &setupState{
		skipLaunch: true,
		result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"},
	}
	st.opts.FreshToolMemory = true
	st.opts.Persistent = true
	st.opts.Tool = mustTool(t, "claude")
	st.opts.ResumeFromID = "s1"
	st.opts.SessionsDir = sessions
	st.opts.Logger = func(string) {}

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	rm, push := -1, -1
	for i, e := range m.log {
		if rm < 0 && strings.HasPrefix(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
			rm = i
		}
		if push < 0 && e == "push /home/code/.claude/history.jsonl" {
			push = i
		}
	}
	if rm < 0 || push < 0 || rm > push {
		t.Errorf("want the memory removed, then the saved history.jsonl pushed; calls: %q", m.log)
	}
}

// A saved session can hold no tool data when coi was killed before its first
// cleanup wrote any: the container may hold the only copy of the
// conversation, so a fresh resume keeps it and warns instead of clearing it.
func TestPhaseResumeRestore_FreshNoSavedDataKeepsMemory(t *testing.T) {
	sessions := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sessions, "s1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessions, "s1", "metadata.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle"}
	st := &setupState{
		skipLaunch: true,
		result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"},
	}
	st.opts.FreshToolMemory = true
	st.opts.Persistent = true
	st.opts.Tool = mustTool(t, "claude")
	st.opts.ResumeFromID = "s1"
	st.opts.SessionsDir = sessions
	st.opts.Logger = func(s string) { logs = append(logs, s) }

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	for _, e := range m.log {
		if strings.HasPrefix(e, "rm -rf -- ") {
			t.Errorf("the container's memory must not be removed without saved data to replace it: %q", m.log)
		}
	}
	if len(m.pushed) != 0 {
		t.Errorf("nothing to restore, but pushed: %q", m.pushed)
	}
	want := "Warning: No saved memory found for session s1; keeping the memory already in the container"
	found := false
	for _, l := range logs {
		if l == want {
			found = true
		}
	}
	if !found {
		t.Errorf("want the warning %q, got %q", want, logs)
	}
}

// The saved session can hold none of the tool's memory files in several ways
// (a save stopped before the tool wrote memory, an unreadable save, a file
// where the config dir should be, a FIFO the restore could not read back):
// the container may hold the only copy of the conversation, so a fresh
// resume keeps it and warns instead of clearing it. A save that cannot be
// read must not lead to a removal either.
func TestPhaseResumeRestore_FreshNoSavedMemoryKeepsMemory(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, session string)
	}{
		{"settings only", func(t *testing.T, session string) {
			dir := filepath.Join(session, ".claude")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"unreadable config dir", func(t *testing.T, session string) {
			if os.Getuid() == 0 {
				t.Skip("root reads any mode")
			}
			dir := filepath.Join(session, ".claude")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "history.jsonl"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(dir, 0o755) })
		}},
		{"unreadable session dir", func(t *testing.T, session string) {
			if os.Getuid() == 0 {
				t.Skip("root reads any mode")
			}
			if err := os.Chmod(session, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(session, 0o755) })
		}},
		{"config path is a file", func(t *testing.T, session string) {
			if err := os.WriteFile(filepath.Join(session, ".claude"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"memory path unreadable", func(t *testing.T, session string) {
			dir := filepath.Join(session, ".claude")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "history.jsonl"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			// An open error that is not not-exist (ELOOP, for any user):
			// the save cannot be confirmed, so nothing may be removed.
			if err := os.Symlink("projects", filepath.Join(dir, "projects")); err != nil {
				t.Fatal(err)
			}
		}},
		{"later path unreadable", func(t *testing.T, session string) {
			dir := filepath.Join(session, ".claude")
			if err := os.MkdirAll(filepath.Join(dir, "projects"), 0o755); err != nil {
				t.Fatal(err)
			}
			// The first path opens, so a check that stops at the first
			// found path would clear the container and lose this one.
			if err := os.Symlink("history.jsonl", filepath.Join(dir, "history.jsonl")); err != nil {
				t.Fatal(err)
			}
		}},
		{"memory dir unreadable", func(t *testing.T, session string) {
			if os.Getuid() == 0 {
				t.Skip("root reads any mode")
			}
			dir := filepath.Join(session, ".claude", "projects")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "memory.md"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(dir, 0o755) })
		}},
		{"memory path is a fifo", func(t *testing.T, session string) {
			dir := filepath.Join(session, ".claude")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(dir, "projects"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			session := filepath.Join(sessions, "s1")
			if err := os.MkdirAll(session, 0o755); err != nil {
				t.Fatal(err)
			}
			c.setup(t, session)
			var logs []string
			m := &memoryManager{probe: "idle"}
			st := &setupState{
				skipLaunch: true,
				result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"},
			}
			st.opts.FreshToolMemory = true
			st.opts.Persistent = true
			st.opts.Tool = mustTool(t, "claude")
			st.opts.ResumeFromID = "s1"
			st.opts.SessionsDir = sessions
			st.opts.Logger = func(s string) { logs = append(logs, s) }

			if _, err := st.phaseResumeRestore(t.Context()); err != nil {
				t.Fatalf("phaseResumeRestore: %v", err)
			}
			for _, e := range m.log {
				if strings.HasPrefix(e, "rm -rf -- ") {
					t.Errorf("the container's memory must not be removed when the saved session holds none: %q", m.log)
				}
			}
			if len(m.pushed) != 0 {
				t.Errorf("nothing to restore, but pushed: %q", m.pushed)
			}
			want := "Warning: No saved memory found for session s1; keeping the memory already in the container"
			found := false
			for _, l := range logs {
				if l == want {
					found = true
				}
			}
			if !found {
				t.Errorf("want the warning %q, got %q", want, logs)
			}
		})
	}
}

// A tool without memory paths has no memory to clear or restore, so a fresh
// resume stays silent even when the saved session holds no config dir.
func TestPhaseResumeRestore_FreshNoMemoryPathsStaysSilent(t *testing.T) {
	sessions := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sessions, "s1"), 0o755); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle"}
	st := &setupState{
		skipLaunch: true,
		result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"},
	}
	st.opts.FreshToolMemory = true
	st.opts.Persistent = true
	st.opts.Tool = mustTool(t, "pi")
	st.opts.ResumeFromID = "s1"
	st.opts.SessionsDir = sessions
	st.opts.Logger = func(s string) { logs = append(logs, s) }

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	for _, e := range m.execs {
		if strings.HasPrefix(e, "rm -rf -- ") {
			t.Errorf("a tool without memory paths must not have memory removed: %q", m.execs)
		}
	}
	for _, l := range logs {
		if strings.Contains(l, "keeping the memory") {
			t.Errorf("no memory warning for a tool without memory paths, got %q", logs)
		}
	}
}

// freshResumeState builds the setupState of a fresh resume of session s1 into
// coi-abc-1: a reused persistent container with [tool] memory = "fresh".
func freshResumeState(t *testing.T, sessions string, m *memoryManager, logs *[]string) *setupState {
	t.Helper()
	st := &setupState{
		skipLaunch: true,
		result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"},
	}
	st.opts.FreshToolMemory = true
	st.opts.Persistent = true
	st.opts.Tool = mustTool(t, "claude")
	st.opts.ResumeFromID = "s1"
	st.opts.SessionsDir = sessions
	st.opts.Logger = func(s string) { *logs = append(*logs, s) }
	return st
}

// writeSavedMemorySave writes the saved copy of session s1: its config dir
// holds claude's projects/ and its metadata.json says it saved at savedAt.
func writeSavedMemorySave(t *testing.T, sessions, savedAt string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(sessions, "s1", ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := fmt.Sprintf(`{"session_id": "s1", "container_name": "coi-abc-1", "saved_at": %q}`, savedAt)
	if err := os.WriteFile(filepath.Join(sessions, "s1", "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
}

// logged reports whether the phase logs hold want as one whole line.
func logged(logs []string, want string) bool {
	for _, l := range logs {
		if l == want {
			return true
		}
	}
	return false
}

// A session saved, resumed and then lost to a crash without saving again: the
// container holds the turns written since the last save, newer than the saved
// copy, so a fresh resume keeps them and warns instead of clearing the
// container and restoring the older copy.
func TestPhaseResumeRestore_FreshContainerMemoryNewerKeeps(t *testing.T) {
	sessions := t.TempDir()
	savedAt := time.Unix(1750000000, 500000000)
	writeSavedMemorySave(t, sessions, savedAt.Format(time.RFC3339Nano))
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "newer"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	for _, e := range m.log {
		if strings.HasPrefix(e, "rm -rf -- ") {
			t.Errorf("the container's newer memory must not be removed for the older saved copy: %q", m.log)
		}
	}
	if len(m.pushed) != 0 {
		t.Errorf("the container's newer memory must not be overwritten, pushed: %q", m.pushed)
	}
	want := "Warning: The container holds memory newer than the saved copy of session s1; keeping the memory already in the container"
	if !logged(logs, want) {
		t.Errorf("want the warning %q, got %q", want, logs)
	}
	probe := ""
	for _, e := range m.execs {
		if strings.Contains(e, "newermt") {
			probe = e
		}
	}
	// The probe compares the memory paths against the match time with its
	// fraction: find weighs fractional seconds (GNU findutils 4.10), and a
	// restore's push finishes before the match time is stamped.
	if probe == "" || !strings.Contains(probe, "/home/code/.claude/projects") ||
		!strings.Contains(probe, "@1750000000.500000000") {
		t.Errorf("want a find probe of the memory paths against @1750000000.500000000, got %q", probe)
	}
	if u := m.users[len(m.users)-1]; u == nil || *u != container.CodeUID {
		t.Errorf("the probe must run as the code user (uid %d), got %v", container.CodeUID, u)
	}
}

// Memory in the container that is not newer than the saved copy (nothing
// written after the save, or nothing at all): the resume clears and restores
// as before.
func TestPhaseResumeRestore_FreshContainerMemoryNotNewerRestores(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "older"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	rm, push := -1, -1
	for i, e := range m.log {
		if rm < 0 && strings.HasPrefix(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
			rm = i
		}
		if push < 0 && e == "push /home/code/.claude/projects" {
			push = i
		}
	}
	if rm < 0 || push < 0 || rm > push {
		t.Errorf("want the memory removed, then the saved projects/ pushed; calls: %q", m.log)
	}
	for _, l := range logs {
		if strings.Contains(l, "keeping the memory") {
			t.Errorf("no keep warning when the saved copy is not older, got %q", logs)
		}
	}
	// The restore made the container's memory and the saved copy match: the
	// match time must be stamped, or the restored files would look newer to
	// the next resume.
	md, err := LoadSessionMetadata(filepath.Join(sessions, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if md.MemoryMatchedAt == "" {
		t.Error("the restore must stamp the match time")
	}
}

// A resume into a recreated container pushes the whole saved config dir:
// the container's memory is the saved copy now, so the match time is stamped
// for the next resume to weigh against.
func TestPhaseResumeRestore_RecreatedContainerStampsMatch(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	var logs []string
	m := &memoryManager{probe: "idle"}
	st := freshResumeState(t, sessions, m, &logs)
	st.skipLaunch = false

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	md, err := LoadSessionMetadata(filepath.Join(sessions, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if md.MemoryMatchedAt == "" {
		t.Errorf("the whole-dir restore must stamp the match time: %+v", md)
	}
}

// A save pulls the container's memory into the copy: the match time is
// stamped, so the next resume weighs the container against the save moment
// and not a later saved_at.
func TestSaveSessionDataStampsMatch(t *testing.T) {
	sessions := t.TempDir()
	m := &memoryManager{probe: "idle"}
	err := saveSessionData(m, "coi-abc-1", "s1", true, "", false, "/w", sessions,
		mustTool(t, "claude"), func(string) {}, func(string) {})
	if err != nil {
		t.Fatalf("saveSessionData: %v", err)
	}
	md, err := LoadSessionMetadata(filepath.Join(sessions, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if md.MemoryMatchedAt == "" {
		t.Errorf("the save must stamp the match time: %+v", md)
	}
}

// A probe the container cannot answer (a failing exec, an answer that is
// neither verdict): the age is unknown, so the resume keeps the container's
// memory and says it could not compare, rather than silently losing turns.
func TestPhaseResumeRestore_FreshContainerMemoryUnreadableKeeps(t *testing.T) {
	cases := []struct {
		name     string
		probe    string
		probeErr error
	}{
		{"unparsable answer", "what", nil},
		{"failed probe", "", errors.New("exec failed")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
			var logs []string
			m := &memoryManager{probe: "idle", memProbe: c.probe, memErr: c.probeErr}
			st := freshResumeState(t, sessions, m, &logs)

			if _, err := st.phaseResumeRestore(t.Context()); err != nil {
				t.Fatalf("phaseResumeRestore: %v", err)
			}
			for _, e := range m.log {
				if strings.HasPrefix(e, "rm -rf -- ") {
					t.Errorf("an unknown age must not clear the container: %q", m.log)
				}
			}
			want := "Warning: Could not compare the container's memory with the saved copy of session s1; keeping the memory already in the container"
			if !logged(logs, want) {
				t.Errorf("want the warning %q, got %q", want, logs)
			}
		})
	}
}

// A saved session whose metadata cannot be read gives no saved_at to compare
// against: the age is unknown, so the resume keeps the container's memory,
// and it does not probe the container without a threshold.
func TestPhaseResumeRestore_FreshSavedAtUnreadableKeeps(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, "not-a-time")
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "newer"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	for _, e := range m.execs {
		if strings.Contains(e, "newermt") {
			t.Errorf("no probe without a saved_at to compare against: %q", e)
		}
	}
	want := "Warning: Could not compare the container's memory with the saved copy of session s1; keeping the memory already in the container"
	if !logged(logs, want) {
		t.Errorf("want the warning %q, got %q", want, logs)
	}
}

// The mark names another session (a later session took the container, or a
// crashed one left it standing there): the memory is not the resumed
// session's, so the resume clears it and restores as before, no warning.
func TestPhaseResumeRestore_FreshOtherSessionMarkRestores(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "notowner"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	rm, push := -1, -1
	for i, e := range m.log {
		if rm < 0 && strings.HasPrefix(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
			rm = i
		}
		if push < 0 && e == "push /home/code/.claude/projects" {
			push = i
		}
	}
	if rm < 0 || push < 0 || rm > push {
		t.Errorf("want the other session's memory removed, then the saved projects/ pushed; calls: %q", m.log)
	}
	for _, l := range logs {
		if strings.Contains(l, "keeping the memory") {
			t.Errorf("no keep warning for another session's memory, got %q", logs)
		}
	}
}

// The keep check: the probe verdicts (the mark and the age), an unreadable
// match time, and the threshold — the match time with its fraction, which
// find compares exactly.
func TestContainerMemoryNewer(t *testing.T) {
	cases := []struct {
		name      string
		savedAt   string // saved_at in s1's metadata; "" writes no metadata
		probe     string
		probeErr  error
		wantKeep  bool
		wantKnown bool
		wantEpoch string
	}{
		{"newer", "2025-06-15T15:06:40Z", "newer", nil, true, true, "@1750000000.000000000"},
		{"older", "2025-06-15T15:06:40Z", "older", nil, false, true, "@1750000000.000000000"},
		{"notowner", "2025-06-15T15:06:40Z", "notowner", nil, false, true, "@1750000000.000000000"},
		{"fraction passes", "2025-06-15T15:06:40.5Z", "older", nil, false, true, "@1750000000.500000000"},
		{"unparsable answer", "2025-06-15T15:06:40Z", "junk", nil, true, false, "@1750000000.000000000"},
		{"probe fails", "2025-06-15T15:06:40Z", "", errors.New("exec failed"), true, false, "@1750000000.000000000"},
		{"no metadata", "", "newer", nil, true, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			if c.savedAt != "" {
				writeSavedMemorySave(t, sessions, c.savedAt)
			}
			m := &memoryManager{memProbe: c.probe, memErr: c.probeErr}
			keep, known := containerMemoryNewer(m, "/home/code", sessions, "s1", "coi-abc-1", mustTool(t, "claude"))
			if keep != c.wantKeep || known != c.wantKnown {
				t.Errorf("containerMemoryNewer = %v, %v; want %v, %v", keep, known, c.wantKeep, c.wantKnown)
			}
			probe := ""
			for _, e := range m.execs {
				if strings.Contains(e, "newermt") {
					probe = e
				}
			}
			if c.wantEpoch == "" {
				if probe != "" {
					t.Errorf("no probe without a saved_at: %q", probe)
				}
			} else if !strings.Contains(probe, c.wantEpoch) {
				t.Errorf("probe must weigh %s: %q", c.wantEpoch, probe)
			}
		})
	}
}

// A tool without memory paths has nothing to compare: the check says restore
// and known, and never probes.
func TestContainerMemoryNewer_ToolWithoutMemoryPaths(t *testing.T) {
	m := &memoryManager{memProbe: "newer"}
	keep, known := containerMemoryNewer(m, "/home/code", t.TempDir(), "s1", "coi-abc-1", mustTool(t, "pi"))
	if keep || !known {
		t.Errorf("containerMemoryNewer = %v, %v; want false, true", keep, known)
	}
	for _, e := range m.execs {
		if strings.Contains(e, "newermt") {
			t.Errorf("no probe for a tool without memory paths: %q", e)
		}
	}
}

// A resume id that is not a safe token never reaches the probe: the age
// stays unknown, so the memory is kept and nothing is interpolated into the
// container's shell command.
func TestContainerMemoryNewer_UnsafeResumeIDKeeps(t *testing.T) {
	sessions := t.TempDir()
	bad := `s1; rm -rf /`
	if err := os.MkdirAll(filepath.Join(sessions, bad, ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := `{"session_id": "s1", "container_name": "coi-abc-1", "saved_at": "2025-06-15T15:06:40Z"}`
	if err := os.WriteFile(filepath.Join(sessions, bad, "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &memoryManager{memProbe: "older"}
	keep, known := containerMemoryNewer(m, "/home/code", sessions, bad, "coi-abc-1", mustTool(t, "claude"))
	if !keep || known {
		t.Errorf("containerMemoryNewer = %v, %v; want true, false", keep, known)
	}
	for _, e := range m.execs {
		if strings.Contains(e, "newermt") {
			t.Errorf("no probe with an unsafe resume id: %q", e)
		}
	}
}

// The threshold is memory_matched_at when metadata has it: a keeping resume
// moved saved_at on, the match time did not move with it.
func TestContainerMemoryNewer_MatchTimeBeatsSavedAt(t *testing.T) {
	sessions := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sessions, "s1", ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := `{"session_id": "s1", "container_name": "coi-abc-1", "saved_at": "2025-06-15T15:11:40Z", "memory_matched_at": "2025-06-15T15:06:40Z"}`
	if err := os.WriteFile(filepath.Join(sessions, "s1", "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &memoryManager{memProbe: "older"}
	keep, known := containerMemoryNewer(m, "/home/code", sessions, "s1", "coi-abc-1", mustTool(t, "claude"))
	if keep || !known {
		t.Errorf("containerMemoryNewer = %v, %v; want false, true", keep, known)
	}
	probe := ""
	for _, e := range m.execs {
		if strings.Contains(e, "newermt") {
			probe = e
		}
	}
	if !strings.Contains(probe, "@1750000000.000000000") {
		t.Errorf("probe must weigh the match time, not the later saved_at: %q", probe)
	}
}

// A keep followed by another crash: the keeping resume's session start
// rewrote saved_at, so the next resume must compare against the match time
// the keep left - metadata's memory_matched_at, carried across the real
// SaveMetadataEarly - not against the moved saved_at, or the kept turns
// would look old and be replaced by the saved copy.
func TestPhaseResumeRestore_SecondCrashKeepsAcrossSaveMetadataEarly(t *testing.T) {
	cases := []struct {
		name    string
		matched string // memory_matched_at in the save; "" leaves it untracked
	}{
		{"tracked", "2025-06-15T15:06:40Z"},
		{"untracked save falls back to saved_at", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
			if c.matched != "" {
				if err := rewriteMemoryMatched(sessions, "s1", c.matched); err != nil {
					t.Fatal(err)
				}
			}
			m := &memoryManager{probe: "idle", memProbe: "newer"}
			var logs []string
			for resume := 1; resume <= 2; resume++ {
				st := freshResumeState(t, sessions, m, &logs)
				if _, err := st.phaseResumeRestore(t.Context()); err != nil {
					t.Fatalf("resume %d: %v", resume, err)
				}
				// The session start that follows this resume's setup: the
				// real SaveMetadataEarly, rewriting saved_at to now.
				if err := SaveMetadataEarly(sessions, "s1", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
					t.Fatal(err)
				}
			}
			probe := ""
			for _, e := range m.execs {
				if strings.Contains(e, "newermt") {
					probe = e
				}
			}
			if !strings.Contains(probe, "@1750000000.000000000") {
				t.Errorf("the second resume must weigh the match time, not the moved saved_at: %q", probe)
			}
			for _, e := range m.log {
				if strings.HasPrefix(e, "rm -rf -- ") {
					t.Errorf("neither resume may clear the kept memory: %q", m.log)
				}
			}
		})
	}
}

// The mark write records the session id as the code user; an id that is not
// a safe token is refused before anything runs.
func TestMarkSessionInContainer(t *testing.T) {
	m := &memoryManager{}
	if err := MarkSessionInContainer(m, "coi-abc-1", "/home/code", "s1"); err != nil {
		t.Fatal(err)
	}
	if len(m.execs) != 1 || m.execs[0] != "printf %s s1 > /home/code/.coi-last-session" {
		t.Errorf("mark exec = %q", m.execs)
	}
	if u := m.users[0]; u == nil || *u != container.CodeUID {
		t.Errorf("the mark must be written as the code user, got %v", u)
	}
	if err := MarkSessionInContainer(m, "coi-abc-1", "/home/code", "bad;id"); err == nil {
		t.Error("an unsafe session id must be refused")
	}
}

// The mark phase records the session on persistent launches only; an
// ephemeral launch or one without an id leaves the container alone.
func TestPhaseSessionMark(t *testing.T) {
	var logs []string
	m := &memoryManager{}
	newState := func(persistent bool, id string) *setupState {
		st := &setupState{result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"}}
		st.opts.Persistent = persistent
		st.opts.SessionID = id
		st.opts.Logger = func(s string) { logs = append(logs, s) }
		return st
	}
	if _, err := newState(true, "s1").phaseSessionMark(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(m.execs) != 1 || !strings.Contains(m.execs[0], "printf %s s1 > /home/code/.coi-last-session") {
		t.Errorf("want the mark exec, got %q", m.execs)
	}
	if _, err := newState(false, "s1").phaseSessionMark(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := newState(true, "").phaseSessionMark(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(m.execs) != 1 {
		t.Errorf("an ephemeral or id-less launch must not mark: %q", m.execs)
	}
}

// The probe is plain sh and find: run it on the host against trees with
// controlled mtimes — the mark (another session's, missing, unreadable), a
// missing path, nothing newer, a newer file in a subdir, a newer file
// itself, a find that fails, and a fractional threshold (GNU findutils
// 4.10 compares fractions).
func TestContainerMemoryNewerProbe(t *testing.T) {
	root := t.TempDir()
	mark := filepath.Join(root, sessionMarkFile)
	if err := os.WriteFile(mark, []byte("s1"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other-mark")
	if err := os.WriteFile(other, []byte("sx"), 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(root, "unreadable-mark")
	if err := os.WriteFile(unreadable, []byte("s1"), 0o000); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(root, "old")
	if err := os.MkdirAll(filepath.Join(old, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(root, "fresh.jsonl")
	newer := filepath.Join(root, "newer")
	if err := os.MkdirAll(filepath.Join(newer, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(root, "broken")
	if err := os.MkdirAll(filepath.Join(broken, "hidden"), 0o755); err != nil {
		t.Fatal(err)
	}
	ago := time.Unix(1600000000, 0)
	hence := time.Unix(1800000000, 0)
	for _, f := range []string{
		filepath.Join(old, "a.jsonl"), filepath.Join(old, "sub", "b.jsonl"),
		filepath.Join(newer, "sub", "c.jsonl"), fresh, filepath.Join(broken, "hidden", "d.jsonl"),
	} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(filepath.Join(old, "a.jsonl"), ago, ago); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(old, "sub", "b.jsonl"), ago, ago); err != nil {
		t.Fatal(err)
	}
	// The dirs themselves must be old too: find weighs a dir's own mtime,
	// which in the container means entries were added after the save.
	for _, d := range []string{filepath.Join(old, "sub"), old, filepath.Join(broken, "hidden"), broken} {
		if err := os.Chtimes(d, ago, ago); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(filepath.Join(newer, "sub", "c.jsonl"), hence, hence); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(fresh, hence, hence); err != nil {
		t.Fatal(err)
	}
	// A file at .3 of a second: find must call it newer than @.2 and not
	// newer than @.5 - find compares fractions, so the threshold keeps its.
	frac := filepath.Join(root, "frac.jsonl")
	if err := os.WriteFile(frac, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fracTime := time.Unix(1750000000, 300000000)
	if err := os.Chtimes(frac, fracTime, fracTime); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		if err := os.Chmod(filepath.Join(broken, "hidden"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(filepath.Join(broken, "hidden"), 0o755) })
	}
	threshold := time.Unix(1750000000, 0)
	cases := []struct {
		name  string
		paths []string
		mark  string
		thr   time.Time
		want  string
		skip  bool
	}{
		{"mark names another session", []string{old}, other, threshold, "notowner", false},
		{"mark missing", []string{old}, root + "/gone-mark", threshold, "notowner", false},
		{"mark unreadable", []string{old}, unreadable, threshold, "unknown", os.Getuid() == 0},
		{"missing path", []string{root + "/gone"}, mark, threshold, "older", false},
		{"nothing newer", []string{old}, mark, threshold, "older", false},
		{"newer in a subdir", []string{newer}, mark, threshold, "newer", false},
		{"newer file itself", []string{fresh}, mark, threshold, "newer", false},
		{"old then newer", []string{old, fresh}, mark, threshold, "newer", false},
		{"unreadable dir", []string{broken}, mark, threshold, "unknown", os.Getuid() == 0},
		{"fraction: .3 newer than .2", []string{frac}, mark, time.Unix(1750000000, 200000000), "newer", false},
		{"fraction: .3 not newer than .5", []string{frac}, mark, time.Unix(1750000000, 500000000), "older", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.skip {
				t.Skip("root reads any mode")
			}
			out, err := exec.Command("sh", "-c", containerMemoryNewerProbe(c.paths, c.mark, "s1", c.thr)).Output()
			if err != nil {
				t.Fatalf("probe run: %v", err)
			}
			if got := strings.TrimSpace(string(out)); got != c.want {
				t.Errorf("probe = %q, want %q", got, c.want)
			}
		})
	}
}

func TestPhaseSetupCLIConfig_FreshClearsOnNewSession(t *testing.T) {
	cases := []struct {
		name     string
		tool     string
		fresh    bool
		resumeID string
		wantRm   bool
	}{
		{"fresh new session", "claude", true, "", true},
		{"fresh resume (restored in phaseResumeRestore)", "claude", true, "s1", false},
		{"keep", "claude", false, "", false},
		{"fresh, tool without memory paths", "pi", true, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &memoryManager{}
			st := &setupState{
				skipLaunch: true,
				restarted:  true,
				result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"},
			}
			st.opts.FreshToolMemory = c.fresh
			st.opts.Persistent = true
			st.opts.Tool = mustTool(t, c.tool)
			st.opts.ResumeFromID = c.resumeID
			st.opts.Logger = func(string) {}

			if _, err := st.phaseSetupCLIConfig(t.Context()); err != nil {
				t.Fatalf("phaseSetupCLIConfig: %v", err)
			}
			rm := false
			for _, e := range m.execs {
				if strings.HasPrefix(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
					rm = true
				}
			}
			if rm != c.wantRm {
				t.Errorf("memory removed = %v, want %v; execs: %q", rm, c.wantRm, m.execs)
			}
			if got := contextInfoFor(st.result, st.opts).MemoryCleared; got != c.wantRm {
				t.Errorf("context MemoryCleared = %v, want %v", got, c.wantRm)
			}
		})
	}
}

// A memory path that is a mount in the container is left alone, and a mount
// below one is passed on to be left out of its push; the other memory paths
// are still restored (#1232).
func TestRestoreToolMemory_SkipsMounts(t *testing.T) {
	sessions := t.TempDir()
	saved := filepath.Join(sessions, "s1", ".claude")
	for _, d := range []string{"projects/-workspace", "projects/mounted"} {
		if err := os.MkdirAll(filepath.Join(saved, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(saved, "history.jsonl"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &memoryManager{probe: "31 22 0:41 / /home/code/.claude/projects/mounted ro - ext4 /dev/sda1 ro\n" +
		"32 22 0:41 / /home/code/.claude/history.jsonl ro - ext4 /dev/sda1 ro\n"}
	if err := restoreToolMemory(m, "s1", "/home/code", sessions, mustTool(t, "claude"), func(string) {}); err != nil {
		t.Fatalf("restoreToolMemory: %v", err)
	}
	want := []string{`dir projects -> /home/code/.claude/projects 1000:1000 skip ["/home/code/.claude/projects/mounted" "/home/code/.claude/history.jsonl"]`}
	if !reflect.DeepEqual(m.pushed, want) {
		t.Errorf("pushed = %q, want %q", m.pushed, want)
	}
}

// ExecScript records the script like ExecCommand: a guest script travels on
// stdin, the tests inspect the same text.
func (m *memoryManager) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	return m.ExecCommand(script, opts)
}
