package session

import (
	"bytes"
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
	if cleared, err := clearToolMemory(m, "/home/code", ti, "", "", func(string) {}); err != nil || !cleared {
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
	if _, err := clearToolMemory(m, "/root", mustTool(t, "codex"), "", "", func(string) {}); err != nil {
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
	if cleared, err := clearToolMemory(m, "/home/code", mustTool(t, "pi"), "", "", func(string) {}); err != nil || cleared {
		t.Fatalf("clearToolMemory = %v, %v; want false, nil", cleared, err)
	}
	if len(m.execs) != 0 {
		t.Errorf("want no exec for a tool without memory paths, got %q", m.execs)
	}
}

func TestClearToolMemory_ExecErrorFails(t *testing.T) {
	m := &memoryManager{err: errors.New("exit status 1")}
	cleared, err := clearToolMemory(m, "/home/code", mustTool(t, "claude"), "", "", func(string) {})
	if cleared || err == nil || !strings.Contains(err.Error(), "failed to clear claude memory") {
		t.Fatalf("want a clear-memory error, got %v", err)
	}
}

// The clear takes the ownership mark down with the memory it erases, in the
// same exec: a death between the two must not leave the old owner's claim on
// erased memory. With a new owner id the exec records it after the removal;
// without one the mark stays empty, naming nobody. An unsafe id is refused
// before anything runs.
func TestClearToolMemory_TakesMarkWithMemory(t *testing.T) {
	ti := mustTool(t, "claude")
	mark := "/home/code/.coi-last-session.claude"
	m := &memoryManager{}
	if _, err := clearToolMemory(m, "/home/code", ti, sessionMarkFile(ti), "", func(string) {}); err != nil {
		t.Fatal(err)
	}
	if len(m.execs) != 1 || !strings.HasPrefix(m.execs[0], ": > "+mark+" && rm -rf -- ") {
		t.Errorf("the mark must go down before the removal, in one exec: %q", m.execs)
	}
	if strings.Contains(m.execs[0], "printf") {
		t.Errorf("without a new owner the mark stays empty: %q", m.execs)
	}
	m = &memoryManager{}
	if _, err := clearToolMemory(m, "/home/code", ti, sessionMarkFile(ti), "s9", func(string) {}); err != nil {
		t.Fatal(err)
	}
	if len(m.execs) != 1 || !strings.HasPrefix(m.execs[0], ": > "+mark+" && rm -rf -- ") ||
		!strings.HasSuffix(m.execs[0], " && printf %s s9 > "+mark) {
		t.Errorf("the new owner must be recorded after the removal, in one exec: %q", m.execs)
	}
	m = &memoryManager{}
	if _, err := clearToolMemory(m, "/home/code", ti, sessionMarkFile(ti), "bad;id", func(string) {}); err == nil {
		t.Error("an unsafe session id must be refused")
	}
	if len(m.execs) != 0 {
		t.Errorf("nothing may run with an unsafe id: %q", m.execs)
	}
}

// The steps are joined with &&: a removal that fails fails the exec, so the
// launch stops instead of marking a clear that did not happen; and a mark
// that cannot be taken down stops the removal, so the old owner's claim
// never survives a half clear. Run for real in sh and bash: dash exits on a
// failed redirection of the : builtin, bash does not, so only bash shows
// that a ';' join would let the removal run after a failed mark.
func TestClearToolMemoryCmd_FailedStepsFail(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root removes and writes anywhere")
	}
	shells := []string{"sh"}
	if _, err := exec.LookPath("bash"); err == nil {
		shells = append(shells, "bash")
	}
	for _, sh := range shells {
		t.Run(sh, func(t *testing.T) {
			root := t.TempDir()
			locked := filepath.Join(root, "mem")
			if err := os.MkdirAll(filepath.Join(locked, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(locked, "sub", "f.jsonl"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(locked, 0o500); err != nil { // no write: unlinking inside fails
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(locked, 0o755) })
			mark := filepath.Join(root, "mark")
			if err := exec.Command(sh, "-c", clearToolMemoryCmd([]string{locked}, mark, "s9")).Run(); err == nil {
				t.Error("a failed removal must fail the clear")
			}
			if b, _ := os.ReadFile(mark); string(b) == "s9" {
				t.Error("a failed removal must not record the new owner")
			}
			// A mark that cannot be taken down (no write perm on its dir)
			// stops the removal too: the old owner's claim must not
			// survive a half clear. Its own tree: the failed removal
			// above already took files with it.
			intact := filepath.Join(root, "intact")
			if err := os.MkdirAll(intact, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(intact, "g.jsonl"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			ro := filepath.Join(root, "ro")
			if err := os.MkdirAll(ro, 0o500); err != nil { // no write: the mark cannot be created
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(ro, 0o755) })
			if err := exec.Command(sh, "-c", clearToolMemoryCmd([]string{intact}, filepath.Join(ro, "mark"), "")).Run(); err == nil {
				t.Error("a mark that cannot be taken down must fail the clear")
			}
			if _, err := os.Stat(filepath.Join(intact, "g.jsonl")); err != nil {
				t.Error("the removal must not run when the mark could not be taken down")
			}
		})
	}
}

// memoryManager is a ContainerManager fake: ExecCommand records the command
// and user and answers probe and err; pushes and chowns are recorded.
type memoryManager struct {
	container.ContainerManager
	probe        string
	err          error
	memProbe     string            // answer for the memory-newer probe (a find command)
	memErr       error             // returned by the memory-newer probe instead
	memProbeByID map[string]string // answer for the probe weighing that session's memory
	memErrByID   map[string]error  // returned by that session's probe instead
	execs        []string
	users        []*int
	pushed       []string
	chowns       []string
	log          []string // execs and pushes in call order
	failAt       string   // a push to this dest fails
	healErr      error    // returned by an exec holding a heal command
	pullErr      error    // returned by the save's PullDirectory instead
	pullFile     string   // content of the history.jsonl the save's PullDirectory writes
	pullAt       time.Time
	pullWait     time.Duration // how long the save's pull stands for the walk
}

func (m *memoryManager) ExecCommand(cmd string, opts container.ExecCommandOptions) (string, error) {
	m.execs = append(m.execs, cmd)
	m.users = append(m.users, opts.User)
	m.log = append(m.log, cmd)
	if strings.Contains(cmd, "newermt") {
		if id, ok := probeSessionID(cmd); ok {
			if ans, has := m.memProbeByID[id]; has {
				if err := m.memErrByID[id]; err != nil {
					return "", err
				}
				return ans, nil
			}
		}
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

// probeSessionID returns the session id a memory-newer probe compares the
// mark against (its `[ "$m" = <id> ]` test).
func probeSessionID(cmd string) (string, bool) {
	const prefix = `[ "$m" = `
	i := strings.Index(cmd, prefix)
	if i < 0 {
		return "", false
	}
	rest := cmd[i+len(prefix):]
	id, _, ok := strings.Cut(rest, " ]")
	return id, ok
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
// staging dir, enough for saveSessionData to swap it in, and records when
// the pull started (the match time must be taken before it).
func (m *memoryManager) PullDirectory(src, dest string) error {
	m.log = append(m.log, "pull "+src)
	m.pullAt = time.Now()
	if m.pullWait > 0 {
		time.Sleep(m.pullWait)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	if m.pullFile != "" {
		if err := os.WriteFile(filepath.Join(dest, "history.jsonl"), []byte(m.pullFile), 0o600); err != nil {
			return err
		}
	}
	return m.pullErr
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
		if rm < 0 && strings.Contains(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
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
		if rm < 0 && strings.Contains(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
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
		if strings.Contains(e, "rm -rf -- ") {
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
				if strings.Contains(e, "rm -rf -- ") {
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
		if strings.Contains(e, "rm -rf -- ") {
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
		if strings.Contains(e, "rm -rf -- ") {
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
		if rm < 0 && strings.Contains(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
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
	// The clear must take the old owner's mark down with the memory it
	// erases (same exec), and the restore must record this session as the
	// new owner only after the push: a resume stopped in between must not
	// leave the old owner's claim standing on the pushed copy.
	trunc, mark := -1, -1
	for i, e := range m.log {
		if trunc < 0 && strings.HasPrefix(e, ": > /home/code/.coi-last-session.claude && rm -rf -- ") {
			trunc = i
		}
		if mark < 0 && e == "printf %s s1 > /home/code/.coi-last-session.claude" {
			mark = i
		}
	}
	if trunc < 0 || mark < 0 || trunc > push || push > mark {
		t.Errorf("want the mark invalidated before the clear and rewritten after the push; calls: %q", m.log)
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
	// The fresh container holds the resumed session's memory now: it must
	// carry the session's mark, or a later crash-resume finds no claim.
	marked := false
	for _, e := range m.log {
		if e == "printf %s s1 > /home/code/.coi-last-session.claude" {
			marked = true
		}
	}
	if !marked {
		t.Errorf("the recreated container must be marked for the resumed session: %q", m.log)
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

// The match time is taken before the pull starts: a tool that outlives coi
// writes turns while the pull walks the tree, and those turns must count as
// newer than the copy that missed them.
func TestSaveSessionData_StampPrecedesThePull(t *testing.T) {
	sessions := t.TempDir()
	m := &memoryManager{probe: "idle", pullWait: 5 * time.Millisecond}
	err := saveSessionData(m, "coi-abc-1", "s1", true, "", false, "/w", sessions,
		mustTool(t, "claude"), func(string) {}, func(string) {})
	if err != nil {
		t.Fatalf("saveSessionData: %v", err)
	}
	md, err := LoadSessionMetadata(filepath.Join(sessions, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	matched, err := time.Parse(time.RFC3339Nano, md.MemoryMatchedAt)
	if err != nil {
		t.Fatalf("match time %q: %v", md.MemoryMatchedAt, err)
	}
	if matched.After(m.pullAt) {
		t.Errorf("the match time must be taken before the pull: stamp %s, pull started %s", matched, m.pullAt)
	}
}

// A save whose pull stopped early stored a partial copy: it matched nothing,
// so the match time must not move - the next resume then weighs the
// container against the last real match and keeps the fuller memory instead
// of replacing it with the partial copy.
func TestSaveSessionData_StoppedSaveKeepsMatchTime(t *testing.T) {
	sessions := t.TempDir()
	// saved_at past the match time, as after a resume that kept: equal times
	// would hide a save that takes saved_at instead of the match time.
	writeSavedMemorySave(t, sessions, "2025-06-15T16:06:40Z")
	if err := rewriteMemoryMatched(sessions, "s1", "2025-06-15T15:06:40Z"); err != nil {
		t.Fatal(err)
	}
	m := &memoryManager{probe: "idle", pullErr: container.ErrPullStopped}
	err := saveSessionData(m, "coi-abc-1", "s1", true, "", false, "/w", sessions,
		mustTool(t, "claude"), func(string) {}, func(string) {})
	if err != nil {
		t.Fatalf("saveSessionData: %v", err)
	}
	md, err := LoadSessionMetadata(filepath.Join(sessions, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if md.MemoryMatchedAt != "2025-06-15T15:06:40Z" {
		t.Errorf("a stopped save must not move the match time: %+v", md)
	}
	if md.SavedAt == "2025-06-15T16:06:40Z" {
		t.Error("sanity: saved_at should have moved")
	}
}

// A session's first save stops early and it has no earlier match time: the
// previous saved_at (the session start) becomes the match time, so turns
// written since the start stay newer than the partial copy - falling back
// to the fresh saved_at would make them look old and restore would drop
// them.
func TestSaveSessionData_StoppedFirstSaveMatchesSessionStart(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, "2025-06-15T15:06:40Z") // no memory_matched_at: never saved in full
	m := &memoryManager{probe: "idle", pullErr: container.ErrPullStopped}
	err := saveSessionData(m, "coi-abc-1", "s1", true, "", false, "/w", sessions,
		mustTool(t, "claude"), func(string) {}, func(string) {})
	if err != nil {
		t.Fatalf("saveSessionData: %v", err)
	}
	md, err := LoadSessionMetadata(filepath.Join(sessions, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if md.MemoryMatchedAt != "2025-06-15T15:06:40Z" {
		t.Errorf("a stopped first save must match at the session start, not fall back to the moved saved_at: %+v", md)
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
				if strings.Contains(e, "rm -rf -- ") {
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

// The mark names nobody (the empty mark a clear left behind when it died
// before writing its new owner): the memory is not the resumed session's
// and belongs to nobody either, so the resume clears it and restores as
// before, no warning, no save.
func TestPhaseResumeRestore_FreshEmptyMarkRestores(t *testing.T) {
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
		if rm < 0 && strings.Contains(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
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

// A later session (s2) crashed in this container: the mark names it, so the
// memory there is s2's and holds turns its last save never wrote. A fresh
// resume of s1 must save that copy into s2 before clearing it, then restore
// s1's own memory as before.
func TestPhaseResumeRestore_FreshSavesCrashedLaterSession(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := `{"session_id": "s2", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z"}`
	if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "newer"}}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	rm, pull, push := -1, -1, -1
	for i, e := range m.log {
		if rm < 0 && strings.Contains(e, "rm -rf -- ") {
			rm = i
		}
		if pull < 0 && strings.HasPrefix(e, "pull /home/code/.claude") {
			pull = i
		}
		if push < 0 && e == "push /home/code/.claude/projects" {
			push = i
		}
	}
	if rm < 0 || pull < 0 || push < 0 || pull > rm || rm > push {
		t.Errorf("want s2's memory pulled before the clear, then s1's restored; calls: %q", m.log)
	}
	// s2's copy is weighed against s2's own match time, not s1's.
	probe := ""
	for _, e := range m.execs {
		if strings.Contains(e, "newermt") && strings.Contains(e, `[ "$m" = s2 ]`) {
			probe = e
		}
	}
	if !strings.Contains(probe, "@1750003600.000000000") {
		t.Errorf("s2's probe must weigh its own saved_at: %q", probe)
	}
	s2md, err := LoadSessionMetadata(filepath.Join(sessions, "s2", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if s2md.MemoryMatchedAt == "" {
		t.Errorf("the save must stamp s2's match time: %+v", s2md)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "s2") {
		t.Errorf("the output must name the session whose memory is saved: %q", logs)
	}
}

// The later session's saved copy is at least as new as the container's
// memory (nothing was written after its last save): the clear erases
// nothing unsaved, so no second save runs and s2 stays as it is.
func TestPhaseResumeRestore_FreshLaterSessionAlreadySavedNotSavedAgain(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := `{"session_id": "s2", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z", "memory_matched_at": "2025-06-15T16:06:40Z"}`
	if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "older"}}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	for _, e := range m.log {
		if strings.HasPrefix(e, "pull ") {
			t.Errorf("an already-saved session must not be saved again: %q", m.log)
		}
	}
	got, err := LoadSessionMetadata(filepath.Join(sessions, "s2", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got.SavedAt != "2025-06-15T16:06:40Z" || got.MemoryMatchedAt != "2025-06-15T16:06:40Z" {
		t.Errorf("s2's metadata must stay as it is: %+v", got)
	}
	rm, push := -1, -1
	for i, e := range m.log {
		if rm < 0 && strings.Contains(e, "rm -rf -- ") {
			rm = i
		}
		if push < 0 && e == "push /home/code/.claude/projects" {
			push = i
		}
	}
	if rm < 0 || push < 0 || rm > push {
		t.Errorf("the clear and the restore must still run; calls: %q", m.log)
	}
}

// The first probe measured the newest memory mtime, so the save decision is
// made on the host and no second container probe runs. A crashed s2 whose
// memory is newer than its own match time is saved.
func TestPhaseResumeRestore_FreshLaterSessionAgeKnownSavesWithoutSecondProbe(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := `{"session_id": "s2", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z", "memory_matched_at": "2025-06-15T16:06:40Z"}`
	if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	// The mark names s2 and its newest memory mtime (1750007200) is after
	// s2's match time (1750003600): save it, weighing the age on the host.
	m := &memoryManager{probe: "idle", memProbe: "notowner s2 1750007200.000000000"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	pulled := false
	for _, e := range m.log {
		if strings.HasPrefix(e, "pull /home/code/.claude") {
			pulled = true
		}
		if strings.Contains(e, "newermt") && strings.Contains(e, `[ "$m" = s2 ]`) {
			t.Errorf("the age was known; no second probe may run: %q", e)
		}
	}
	if !pulled {
		t.Errorf("s2's newer memory must be saved: %q", m.log)
	}
	s2md, err := LoadSessionMetadata(filepath.Join(sessions, "s2", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if s2md.MemoryMatchedAt == "" {
		t.Errorf("the save must stamp s2's match time: %+v", s2md)
	}
}

// The first probe measured the newest memory mtime and it is no newer than
// s2's own match time: the saved copy already holds it, so nothing is pulled
// and no second probe runs.
func TestPhaseResumeRestore_FreshLaterSessionAlreadySavedAgeKnownNoProbe(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := `{"session_id": "s2", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z", "memory_matched_at": "2025-06-15T16:06:40Z"}`
	if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	// newest mtime 1750000000 is at or before s2's match time 1750003600.
	m := &memoryManager{probe: "idle", memProbe: "notowner s2 1750000000.000000000"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	for _, e := range m.log {
		if strings.HasPrefix(e, "pull ") {
			t.Errorf("memory no newer than s2's match time must not be saved: %q", m.log)
		}
		if strings.Contains(e, "newermt") && strings.Contains(e, `[ "$m" = s2 ]`) {
			t.Errorf("the age was known; no second probe may run: %q", e)
		}
	}
	rm, push := -1, -1
	for i, e := range m.log {
		if rm < 0 && strings.Contains(e, "rm -rf -- ") {
			rm = i
		}
		if push < 0 && e == "push /home/code/.claude/projects" {
			push = i
		}
	}
	if rm < 0 || push < 0 || rm > push {
		t.Errorf("the clear and the restore must still run; calls: %q", m.log)
	}
}

// The later session crashed twice without ever saving: its saved_at moved
// to the second start, past the turns written after the first one, so the
// container's memory is weighed against the epoch and saved whole.
func TestPhaseResumeRestore_FreshLaterSessionNeverSavedTwoCrashes(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	for i := 0; i < 2; i++ {
		if err := SaveMetadataEarly(sessions, "s2", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
			t.Fatal(err)
		}
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "newer"}}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	probe := ""
	for _, e := range m.execs {
		if strings.Contains(e, "newermt") && strings.Contains(e, `[ "$m" = s2 ]`) {
			probe = e
		}
	}
	if !strings.Contains(probe, "@0.000000000") {
		t.Errorf("a never-saved session's memory must be weighed against the epoch: %q", probe)
	}
	pulled := false
	for _, e := range m.log {
		if strings.HasPrefix(e, "pull /home/code/.claude") {
			pulled = true
		}
	}
	if !pulled {
		t.Errorf("s2 must hold the container's memory: %q", m.log)
	}
	if _, err := os.Stat(filepath.Join(sessions, "s2", ".claude")); err != nil {
		t.Errorf("s2 must hold the pulled config dir: %v", err)
	}
}

// The mark names a session with no metadata at all (its setup died before
// the first write): with memory in the container it is saved under that id
// with this launch's settings; with none, no session is created.
func TestPhaseResumeRestore_FreshLaterSessionWithoutMetadata(t *testing.T) {
	cases := []struct {
		name      string
		s2Probe   string
		wantSaved bool
	}{
		{"memory in the container", "newer", true},
		{"no memory", "older", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
			var logs []string
			m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": c.s2Probe}}
			st := freshResumeState(t, sessions, m, &logs)

			if _, err := st.phaseResumeRestore(t.Context()); err != nil {
				t.Fatalf("phaseResumeRestore: %v", err)
			}
			_, err := os.Stat(filepath.Join(sessions, "s2"))
			if saved := err == nil; saved != c.wantSaved {
				t.Errorf("s2 session dir = %v, want saved = %v; calls: %q", saved, c.wantSaved, m.log)
			}
			if c.wantSaved {
				md, err := LoadSessionMetadata(filepath.Join(sessions, "s2", "metadata.json"))
				if err != nil {
					t.Fatal(err)
				}
				if md.ContainerName != "coi-abc-1" || !md.Persistent || md.Workspace != "" || md.ProfileName != "" {
					t.Errorf("s2 must be recorded with this launch's settings: %+v", md)
				}
			}
		})
	}
}

// The mark names a session that moved to another container (--slot): its
// saved copy may be newer than what stands here, so it stays byte-identical
// and the container's memory goes under a fresh id instead. Unreadable
// metadata is treated the same way.
func TestPhaseResumeRestore_FreshLaterSessionMovedKeepsItsCopy(t *testing.T) {
	cases := []struct {
		name string
		md   string
	}{
		{"metadata names another container", `{"session_id": "s2", "container_name": "coi-abc-2", "saved_at": "2025-06-15T16:06:40Z"}`},
		{"metadata unreadable", `{not json`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
			if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
				t.Fatal(err)
			}
			mdPath := filepath.Join(sessions, "s2", "metadata.json")
			if err := os.WriteFile(mdPath, []byte(c.md), 0o600); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(mdPath)
			if err != nil {
				t.Fatal(err)
			}
			var logs []string
			m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "newer"}}
			st := freshResumeState(t, sessions, m, &logs)

			if _, err := st.phaseResumeRestore(t.Context()); err != nil {
				t.Fatalf("phaseResumeRestore: %v", err)
			}
			after, err := os.ReadFile(mdPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Errorf("s2's copy must stay as it is: %q -> %q", before, after)
			}
			newID := ""
			entries, err := os.ReadDir(sessions)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if e.IsDir() && e.Name() != "s1" && e.Name() != "s2" {
					newID = e.Name()
				}
			}
			if newID == "" {
				t.Fatal("a new session must hold the pulled memory")
			}
			md, err := LoadSessionMetadata(filepath.Join(sessions, newID, "metadata.json"))
			if err != nil {
				t.Fatal(err)
			}
			if md.ContainerName != "coi-abc-1" {
				t.Errorf("the new session must name this container: %+v", md)
			}
			all := strings.Join(logs, "\n")
			if !strings.Contains(all, "s2") || !strings.Contains(all, newID) {
				t.Errorf("the output must name both ids: %q", logs)
			}
		})
	}
}

// A save that cannot finish refuses the resume: the clear, the restore and
// the mark write never run, so the conversation stays in the container.
func TestPhaseResumeRestore_FreshFailedSaveRefuses(t *testing.T) {
	pullFail := errors.New("pull failed: connection reset")
	cases := []struct {
		name       string
		pullErr    error
		wantRemedy string
		wantIs     error
	}{
		{"pull fails", pullFail, "coi shell --resume=s2", pullFail},
		{"pull stops early", container.ErrPullStopped, "coi shell --resume=s2", nil},
		{"config dir missing", errors.New("no such file or directory"), "failed to pull .claude directory: no such file or directory", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
			if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
				t.Fatal(err)
			}
			md := `{"session_id": "s2", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z"}`
			if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md), 0o600); err != nil {
				t.Fatal(err)
			}
			var logs []string
			m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "newer"}, pullErr: c.pullErr}
			st := freshResumeState(t, sessions, m, &logs)

			_, err := st.phaseResumeRestore(t.Context())
			if err == nil {
				t.Fatal("a failed save must refuse the resume")
			}
			if !strings.Contains(err.Error(), "s2") {
				t.Errorf("the error must name the session: %v", err)
			}
			if !strings.Contains(err.Error(), c.wantRemedy) {
				t.Errorf("the error must say %q: %v", c.wantRemedy, err)
			}
			if !strings.Contains(err.Error(), "coi shell --resume=s1 --slot") {
				t.Errorf("the error must offer the --slot remedy: %v", err)
			}
			if c.wantIs != nil && !errors.Is(err, c.wantIs) {
				t.Errorf("the save error must survive for the exit-code mapping: %v", err)
			}
			for _, e := range m.log {
				if strings.Contains(e, "rm -rf -- ") || strings.HasPrefix(e, "push ") || strings.HasPrefix(e, "printf %s") {
					t.Errorf("nothing may be cleared, pushed or marked after a failed save: %q", m.log)
				}
			}
		})
	}
}

// savedTree returns every path under dir with its mode and, for a readable
// file, its content.
func savedTree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		var content []byte
		if fi.Mode().IsRegular() && fi.Mode().Perm() != 0 {
			if content, err = os.ReadFile(p); err != nil {
				return err
			}
		}
		rel, err := filepath.Rel(dir, p)
		fmt.Fprintf(&b, "%s %s %q\n", rel, fi.Mode(), content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A refused save changes nothing in the sessions dir, whatever the owner had
// saved, so the retry weighs the memory against the same threshold, pulls
// again and never clears.
func TestPhaseResumeRestore_FreshFailedSaveRetrySavesAgain(t *testing.T) {
	start := func(t *testing.T, sessions, containerName string) {
		if err := SaveMetadataEarly(sessions, "s2", containerName, "/w", true, "", false, Provenance{}); err != nil {
			t.Fatal(err)
		}
	}
	savedCopy := func(sessions string) string { return filepath.Join(sessions, "s2", ".claude") }
	// Older than the saved_at start writes: weighed against that instead of
	// the epoch, this memory would count as saved and be cleared.
	hourAgo := time.Now().Add(-time.Hour)
	owners := []struct {
		name   string
		memory time.Time
		setup  func(t *testing.T, sessions string)
	}{
		{"no metadata", hourAgo, func(*testing.T, string) {}},
		{"never saved", hourAgo, func(t *testing.T, sessions string) {
			start(t, sessions, "coi-abc-1")
		}},
		{"saved copy without memory files", hourAgo, func(t *testing.T, sessions string) {
			start(t, sessions, "coi-abc-1")
			if err := os.MkdirAll(savedCopy(sessions), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(savedCopy(sessions), "settings.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"saved copy with an unreadable memory file", hourAgo, func(t *testing.T, sessions string) {
			if os.Getuid() == 0 {
				t.Skip("root reads any mode")
			}
			start(t, sessions, "coi-abc-1")
			writeSavedCopy(t, savedCopy(sessions), "saved")
			writeSavedCopy(t, filepath.Join(savedCopy(sessions), "projects"), "turns")
			if err := os.Chmod(filepath.Join(savedCopy(sessions), "history.jsonl"), 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"swap interrupted, previous copy aside", hourAgo, func(t *testing.T, sessions string) {
			start(t, sessions, "coi-abc-1")
			writeSavedCopy(t, savedCopy(sessions)+previousSuffix, "saved")
		}},
		{"swap interrupted, new copy complete", hourAgo, func(t *testing.T, sessions string) {
			start(t, sessions, "coi-abc-1")
			writeSavedCopy(t, savedCopy(sessions)+completeSuffix, "saved")
		}},
		{"saved copy, no metadata", hourAgo, func(t *testing.T, sessions string) {
			writeSavedCopy(t, savedCopy(sessions), "saved")
		}},
		{"full saved copy", time.Now().Add(time.Hour), func(t *testing.T, sessions string) {
			start(t, sessions, "coi-abc-1")
			writeSavedCopy(t, savedCopy(sessions), "saved")
		}},
		{"moved to another container", hourAgo, func(t *testing.T, sessions string) {
			start(t, sessions, "coi-abc-2")
			writeSavedCopy(t, savedCopy(sessions), "saved")
		}},
	}
	failures := []struct {
		name    string
		pullErr error
	}{
		{"pull fails", errors.New("connection reset")},
		{"pull stops early", container.ErrPullStopped},
		{"config dir missing", errors.New("no such file or directory")},
	}
	for _, o := range owners {
		for _, f := range failures {
			t.Run(o.name+"/"+f.name, func(t *testing.T) {
				sessions := t.TempDir()
				writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
				o.setup(t, sessions)
				before := savedTree(t, sessions)
				for attempt := 1; attempt <= 2; attempt++ {
					var logs []string
					m := &memoryManager{probe: "idle", memProbe: fmt.Sprintf("notowner s2 %d.0", o.memory.Unix()), pullErr: f.pullErr}
					st := freshResumeState(t, sessions, m, &logs)
					if _, err := st.phaseResumeRestore(t.Context()); err == nil {
						t.Fatalf("attempt %d: an unfinished save must refuse the resume", attempt)
					}
					calls := strings.Join(m.log, "\n")
					if !strings.Contains(calls, "pull /home/code/.claude") {
						t.Errorf("attempt %d: the memory must be pulled: %q", attempt, m.log)
					}
					if strings.Contains(calls, "rm -rf -- ") {
						t.Errorf("attempt %d: the refused resume must not clear: %q", attempt, m.log)
					}
					if after := savedTree(t, sessions); after != before {
						t.Errorf("attempt %d: the refused save changed the sessions dir\nbefore:\n%s\nafter:\n%s", attempt, before, after)
					}
				}
			})
		}
	}
}

// skippedFileManager is memoryManager with skippedFileFake's bounded pull.
type skippedFileManager struct{ *memoryManager }

func (skippedFileManager) PullDirectoryBounded(src, dest string, stall time.Duration, whole bool, debug, warn func(string)) error {
	return skippedFileFake{}.PullDirectoryBounded(src, dest, stall, whole, debug, warn)
}

// A pull that would skip a regular memory file refuses the resume: the clear
// would delete the only copy of that file.
func TestPhaseResumeRestore_FreshSkippedMemoryFileRefuses(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	if err := SaveMetadataEarly(sessions, "s2", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	before := savedTree(t, sessions)
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: fmt.Sprintf("notowner s2 %d.0", time.Now().Unix())}
	st := freshResumeState(t, sessions, m, &logs)
	st.result.Manager = skippedFileManager{m}
	_, err := st.phaseResumeRestore(t.Context())
	if err == nil || !strings.Contains(err.Error(), "/home/code/.claude/history.jsonl") {
		t.Errorf("err = %v, want the skipped file named", err)
	}
	if calls := strings.Join(m.log, "\n"); strings.Contains(calls, "rm -rf -- ") {
		t.Errorf("the refused resume must not clear: %q", m.log)
	}
	if after := savedTree(t, sessions); after != before {
		t.Errorf("the refused save changed the sessions dir\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// A refused save for a tool with a nested config dir (.config/goose) leaves no
// part of the new session's directory.
func TestPhaseResumeRestore_FreshFailedSaveNestedConfigDirLeavesNothing(t *testing.T) {
	sessions := t.TempDir()
	goose := mustTool(t, "goose")
	memory := goose.(tool.ToolWithMemoryPaths).MemoryPaths()[0]
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	if err := os.MkdirAll(filepath.Join(sessions, "s1", goose.ConfigDirName(), memory), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveMetadataEarly(sessions, "s2", "coi-abc-2", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	before := savedTree(t, sessions)
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: fmt.Sprintf("notowner s2 %d.0", time.Now().Unix()), pullErr: container.ErrPullStopped}
	st := freshResumeState(t, sessions, m, &logs)
	st.opts.Tool = goose
	if _, err := st.phaseResumeRestore(t.Context()); err == nil {
		t.Fatal("a save that stopped early must refuse the resume")
	}
	if after := savedTree(t, sessions); after != before {
		t.Errorf("the refused save changed the sessions dir\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// A complete save over an interrupted swap stores the container's memory and
// leaves no swap sibling behind.
func TestPhaseResumeRestore_FreshSaveOverInterruptedSwap(t *testing.T) {
	for _, suffix := range []string{completeSuffix, previousSuffix} {
		t.Run(suffix, func(t *testing.T) {
			sessions := t.TempDir()
			writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
			if err := SaveMetadataEarly(sessions, "s2", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
				t.Fatal(err)
			}
			live := filepath.Join(sessions, "s2", ".claude")
			writeSavedCopy(t, live+suffix, "saved")
			var logs []string
			m := &memoryManager{probe: "idle", memProbe: fmt.Sprintf("notowner s2 %d.0", time.Now().Unix()), pullFile: "container"}
			st := freshResumeState(t, sessions, m, &logs)
			if _, err := st.phaseResumeRestore(t.Context()); err != nil {
				t.Fatalf("phaseResumeRestore: %v", err)
			}
			assertSavedCopy(t, live, "container")
		})
	}
}

// A save whose metadata cannot be written has no match time to weigh the next
// resume against, so it refuses too.
func TestPhaseResumeRestore_FreshSaveMetadataUnwritableRefuses(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes any mode")
	}
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	if err := SaveMetadataEarly(sessions, "s2", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(sessions, "s2", "metadata.json"), 0o400); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: fmt.Sprintf("notowner s2 %d.0", time.Now().Unix())}
	st := freshResumeState(t, sessions, m, &logs)
	_, err := st.phaseResumeRestore(t.Context())
	if err == nil || !strings.Contains(err.Error(), "failed to save metadata") {
		t.Errorf("err = %v, want the failed metadata write", err)
	}
	if calls := strings.Join(m.log, "\n"); strings.Contains(calls, "rm -rf -- ") {
		t.Errorf("the refused resume must not clear: %q", m.log)
	}
}

// After a refused displaced save, resuming the owner itself finds it with no
// saved copy (the refused save left none): the container's memory is kept,
// not replaced by a partial copy the failed save would have left.
func TestPhaseResumeRestore_FreshFailedSaveThenResumeOwnerKeeps(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: fmt.Sprintf("notowner s2 %d.000000000", time.Now().Add(-time.Hour).Unix()), pullErr: container.ErrPullStopped}
	st := freshResumeState(t, sessions, m, &logs)
	if _, err := st.phaseResumeRestore(t.Context()); err == nil {
		t.Fatal("a save that stopped early must refuse the resume")
	}
	logs = nil
	m2 := &memoryManager{probe: "idle", memProbe: "older"}
	st2 := freshResumeState(t, sessions, m2, &logs)
	st2.opts.ResumeFromID = "s2"
	if _, err := st2.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	if !logged(logs, "Warning: No saved memory found for session s2; keeping the memory already in the container") {
		t.Errorf("the owner's resume must keep the container's memory: %q", logs)
	}
	for _, e := range m2.log {
		if strings.Contains(e, "rm -rf -- ") || strings.HasPrefix(e, "pull ") {
			t.Errorf("the owner's resume may neither clear nor pull: %q", m2.log)
		}
	}
}

// The owner moved to another container and this one holds no memory of it:
// the age check says there is nothing to save, so the launch must not
// announce a new session it never creates.
func TestPhaseResumeRestore_FreshMovedOwnerWithoutMemoryAnnouncesNothing(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	if err := SaveMetadataEarly(sessions, "s2", "coi-abc-2", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "notowner s2 ", memProbeByID: map[string]string{"s2": "older"}}
	st := freshResumeState(t, sessions, m, &logs)
	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	if all := strings.Join(logs, "\n"); strings.Contains(all, "new session") {
		t.Errorf("nothing is saved, so no new session may be announced: %q", logs)
	}
	entries, err := os.ReadDir(sessions)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() && e.Name() != "s1" && e.Name() != "s2" {
			t.Errorf("no new session may be created: %s", e.Name())
		}
	}
}

// The printed resume commands must repeat the profile that selects the
// tool, or the resume they suggest cannot find the session it names.
func TestPhaseResumeRestore_FreshSaveRepeatsProfile(t *testing.T) {
	t.Run("refused save repeats both profiles", func(t *testing.T) {
		sessions := t.TempDir()
		if err := os.MkdirAll(filepath.Join(sessions, "s1", ".claude", "projects"), 0o755); err != nil {
			t.Fatal(err)
		}
		md1 := `{"session_id": "s1", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z", "profile_name": "cx"}`
		if err := os.WriteFile(filepath.Join(sessions, "s1", "metadata.json"), []byte(md1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
			t.Fatal(err)
		}
		md2 := `{"session_id": "s2", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z", "profile_name": "cx"}`
		if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md2), 0o600); err != nil {
			t.Fatal(err)
		}
		var logs []string
		m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "newer"}, pullErr: errors.New("pull failed")}
		st := freshResumeState(t, sessions, m, &logs)
		_, err := st.phaseResumeRestore(t.Context())
		if err == nil {
			t.Fatal("a failed save must refuse the resume")
		}
		for _, want := range []string{"coi shell --resume=s1 --profile cx --slot <n>", "coi shell --resume=s2 --profile cx"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error must carry %q: %v", want, err)
			}
		}
	})
	t.Run("saved session carries the launch profile", func(t *testing.T) {
		sessions := t.TempDir()
		writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
		var logs []string
		m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "newer"}}
		st := freshResumeState(t, sessions, m, &logs)
		st.opts.ProfileName = "cx"
		if _, err := st.phaseResumeRestore(t.Context()); err != nil {
			t.Fatalf("phaseResumeRestore: %v", err)
		}
		md, err := LoadSessionMetadata(filepath.Join(sessions, "s2", "metadata.json"))
		if err != nil {
			t.Fatal(err)
		}
		if md.ProfileName != "cx" {
			t.Errorf("the saved session must record the launch profile: %+v", md)
		}
		if all := strings.Join(logs, "\n"); !strings.Contains(all, "resume it with coi shell --resume=s2 --profile cx") {
			t.Errorf("the resume line must repeat the profile: %q", logs)
		}
	})
}

// The save into the owner's own session keeps its persistent flag, profile
// and workspace: the session must resume as it was, not as this launch runs.
func TestPhaseResumeRestore_FreshSaveKeepsOwnerSettings(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md2 := `{"session_id": "s2", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z", "persistent": false, "profile_name": "work", "workspace": "/other"}`
	if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md2), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: fmt.Sprintf("notowner s2 %d.000000000", time.Now().Unix())}
	st := freshResumeState(t, sessions, m, &logs)
	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	md, err := LoadSessionMetadata(filepath.Join(sessions, "s2", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if md.Persistent || md.ProfileName != "work" || md.Workspace != "/other" {
		t.Errorf("the save must keep the owner's persistent flag, profile and workspace: %+v", md)
	}
}

// The owner moved to another container: resuming it in place would not touch
// this container, so the remedy must not offer it - only the --slot remedy
// reaches this container's memory.
func TestPhaseResumeRestore_FreshMovedOwnerRemedySkipsInPlaceResume(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	if err := SaveMetadataEarly(sessions, "s2", "coi-abc-2", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "newer"}, pullErr: errors.New("pull failed")}
	st := freshResumeState(t, sessions, m, &logs)
	_, err := st.phaseResumeRestore(t.Context())
	if err == nil {
		t.Fatal("a failed save must refuse the resume")
	}
	if strings.Contains(err.Error(), "keep its memory in place") {
		t.Errorf("resuming the moved owner would not touch this container: %v", err)
	}
	if !strings.Contains(err.Error(), "--slot") {
		t.Errorf("the remedy must offer a free slot: %v", err)
	}
}

// The second probe finds the memory not newer than the owner's match time
// (no mark and nothing newer): the owner's saved copy already holds it, so
// nothing is pulled for it.
func TestPhaseResumeRestore_FreshSecondProbeNomarkOlderSkips(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 0).Format(time.RFC3339Nano))
	if err := SaveMetadataEarly(sessions, "s2", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "notowner s2", memProbeByID: map[string]string{"s2": "nomarkolder"}}
	st := freshResumeState(t, sessions, m, &logs)
	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	cleared := false
	for _, e := range m.log {
		if strings.HasPrefix(e, "pull ") {
			t.Errorf("memory already as new as the owner's copy must not be pulled: %q", m.log)
		}
		if strings.Contains(e, "rm -rf -- ") {
			cleared = true
		}
	}
	if !cleared {
		t.Errorf("the clear must still run: %q", m.log)
	}
}

// The container cannot tell whether its memory is newer than the owner's
// saved copy (the probe fails or says unknown): the safe direction is to
// save it.
func TestPhaseResumeRestore_FreshLaterSessionAgeUnknownSaves(t *testing.T) {
	cases := []struct {
		name  string
		probe string
		pErr  error
	}{
		{"probe says unknown", "unknown", nil},
		{"probe fails", "", errors.New("exec failed")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
			if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
				t.Fatal(err)
			}
			md := `{"session_id": "s2", "container_name": "coi-abc-1", "saved_at": "2025-06-15T16:06:40Z"}`
			if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md), 0o600); err != nil {
				t.Fatal(err)
			}
			var logs []string
			m := &memoryManager{
				probe:        "idle",
				memProbe:     "notowner s2",
				memProbeByID: map[string]string{"s2": c.probe},
				memErrByID:   map[string]error{"s2": c.pErr},
			}
			st := freshResumeState(t, sessions, m, &logs)

			if _, err := st.phaseResumeRestore(t.Context()); err != nil {
				t.Fatalf("phaseResumeRestore: %v", err)
			}
			pulled := false
			for _, e := range m.log {
				if strings.HasPrefix(e, "pull /home/code/.claude") {
					pulled = true
				}
			}
			if !pulled {
				t.Errorf("an undateable memory must be saved: %q", m.log)
			}
		})
	}
}

// A mark holding an id that is not a safe token names nobody: the resume
// clears as before, saving nothing and creating no session.
func TestPhaseResumeRestore_FreshUnsafeMarkIDRestores(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "notowner s2;rm -rf /"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	cleared := false
	for _, e := range m.log {
		if strings.Contains(e, "rm -rf -- ") {
			cleared = true
		}
		if strings.HasPrefix(e, "pull ") {
			t.Errorf("an unsafe mark id must not save anything: %q", m.log)
		}
	}
	if !cleared {
		t.Errorf("the clear must still run: %q", m.log)
	}
}

// A missing mark with newer memory, but the saved metadata names this very
// container (a container started by a coi that wrote no marks, then a
// crash): the newer memory is plausibly this session's own, so the resume
// keeps it and says it could not compare, instead of silently clearing the
// turns the upgrade was supposed to protect.
func TestPhaseResumeRestore_MissingMarkKeepsWithWarning(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "nomark"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	for _, e := range m.log {
		if strings.Contains(e, "rm -rf -- ") {
			t.Errorf("a missing mark must not clear newer memory: %q", m.log)
		}
	}
	want := "Warning: Could not compare the container's memory with the saved copy of session s1; keeping the memory already in the container"
	if !logged(logs, want) {
		t.Errorf("want the warning %q, got %q", want, logs)
	}
	// The keep weighed the saved_at fallback (the save predates match-time
	// tracking): it must be materialized, or a second crash would compare
	// against a saved_at this resume has already moved on from.
	md, err := LoadSessionMetadata(filepath.Join(sessions, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if md.MemoryMatchedAt == "" {
		t.Errorf("the keep must materialize the match time: %+v", md)
	}
}

// A missing mark with newer memory, but the saved session names another
// container: that memory cannot hold this session's turns, so the resume
// clears and restores as fresh means, with no keep warning.
func TestPhaseResumeRestore_MissingMarkOtherContainerRestores(t *testing.T) {
	sessions := t.TempDir()
	writeSavedMemorySave(t, sessions, time.Unix(1750000000, 500000000).Format(time.RFC3339Nano))
	mdPath := filepath.Join(sessions, "s1", "metadata.json")
	md, err := LoadSessionMetadata(mdPath)
	if err != nil {
		t.Fatal(err)
	}
	md.ContainerName = "coi-xyz-9"
	if err := saveMetadata(mdPath, *md); err != nil {
		t.Fatal(err)
	}
	var logs []string
	m := &memoryManager{probe: "idle", memProbe: "nomark"}
	st := freshResumeState(t, sessions, m, &logs)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	restored := false
	for _, e := range m.log {
		if strings.Contains(e, "rm -rf -- ") {
			restored = true
		}
	}
	if !restored {
		t.Errorf("another container's memory must be cleared and the saved copy restored: %q", m.log)
	}
	for _, l := range logs {
		if strings.Contains(l, "keeping the memory") {
			t.Errorf("no keep warning for another container's memory, got %q", logs)
		}
	}
}

// No mark, and a later saved session of the same tool names this container
// too (both used it before the upgrade): the memory there is the newer
// session's, so resuming the older one saves that session's unsaved copy
// into it first, then restores its own. When the later session names
// another container, the older one is the newest that names this one, and
// keeps.
func TestPhaseResumeRestore_MissingMarkLaterSessionRestores(t *testing.T) {
	cases := []struct {
		name       string
		probe      string // s1's verdict
		laterNames string
		wantKeep   bool
		wantSaved  bool // s2's copy is saved into s2 before the clear
	}{
		{"later session names this container", "nomark", "coi-abc-1", false, true},
		{"later session names another container", "nomark", "coi-xyz-9", true, false},
		{"older memory, later session names this container", "nomarkolder", "coi-abc-1", false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// newestSessionForContainer scans baseDir/<tool sessions
			// dir>, so the save must sit where the real layout puts it.
			base := t.TempDir()
			sessions := filepath.Join(base, mustTool(t, "claude").SessionsDirName())
			writeSavedMemorySave(t, sessions, "2025-06-15T15:06:40Z")
			if err := os.MkdirAll(filepath.Join(sessions, "s2", ".claude", "projects"), 0o755); err != nil {
				t.Fatal(err)
			}
			md := fmt.Sprintf(`{"session_id": "s2", "container_name": %q, "saved_at": "2025-06-15T16:06:40Z"}`, c.laterNames)
			if err := os.WriteFile(filepath.Join(sessions, "s2", "metadata.json"), []byte(md), 0o600); err != nil {
				t.Fatal(err)
			}
			var logs []string
			m := &memoryManager{probe: "idle", memProbe: c.probe, memProbeByID: map[string]string{"s2": "nomark"}}
			st := freshResumeState(t, sessions, m, &logs)

			if _, err := st.phaseResumeRestore(t.Context()); err != nil {
				t.Fatalf("phaseResumeRestore: %v", err)
			}
			cleared, pulled := false, false
			for _, e := range m.log {
				if strings.Contains(e, "rm -rf -- ") {
					cleared = true
				}
				if strings.HasPrefix(e, "pull /home/code/.claude") {
					pulled = true
				}
			}
			if cleared == c.wantKeep {
				t.Errorf("cleared = %v, want keep = %v; calls: %q", cleared, c.wantKeep, m.log)
			}
			if pulled != c.wantSaved {
				t.Errorf("s2 saved = %v, want %v; calls: %q", pulled, c.wantSaved, m.log)
			}
			warned := logged(logs, "Warning: Could not compare the container's memory with the saved copy of session s1; keeping the memory already in the container")
			if warned != c.wantKeep {
				t.Errorf("keep warning = %v, want keep = %v; logs: %q", warned, c.wantKeep, logs)
			}
		})
	}
}

// The keep check: the probe verdicts (the mark and the age), an unreadable
// match time, and the threshold — the match time with its fraction, which
// find compares exactly. The owner names the session a clear must save for,
// and the newest mtime the notowner probe measured lets the caller weigh
// that memory on the host.
func TestContainerMemoryNewer(t *testing.T) {
	cases := []struct {
		name            string
		savedAt         string // saved_at in s1's metadata; "" writes no metadata
		probe           string
		probeErr        error
		wantKeep        bool
		wantKnown       bool
		wantOwner       string
		wantNewestKnown bool
		wantNewest      string // disp.newest as sec.nsec; "" when not measured
		wantEpoch       string
	}{
		{"newer", "2025-06-15T15:06:40Z", "newer", nil, true, true, "", false, "", "@1750000000.000000000"},
		{"older", "2025-06-15T15:06:40Z", "older", nil, false, true, "", false, "", "@1750000000.000000000"},
		{"notowner", "2025-06-15T15:06:40Z", "notowner", nil, false, true, "", false, "", "@1750000000.000000000"},
		{"notowner names a session", "2025-06-15T15:06:40Z", "notowner s2", nil, false, true, "s2", false, "", "@1750000000.000000000"},
		{"notowner with an mtime", "2025-06-15T15:06:40Z", "notowner s2 1750003600.5", nil, false, true, "s2", true, "1750003600.500000000", "@1750000000.000000000"},
		{"notowner with an unparseable mtime", "2025-06-15T15:06:40Z", "notowner s2 junk", nil, false, true, "s2", false, "", "@1750000000.000000000"},
		{"notowner names an unsafe id", "2025-06-15T15:06:40Z", "notowner s2;rm", nil, false, true, "", false, "", "@1750000000.000000000"},
		{"notowner unsafe id with an mtime", "2025-06-15T15:06:40Z", "notowner s2;rm 1750003600.5", nil, false, true, "", false, "", "@1750000000.000000000"},
		{"nomark names this container", "2025-06-15T15:06:40Z", "nomark", nil, true, false, "", false, "", "@1750000000.000000000"},
		{"nomarkolder names this container", "2025-06-15T15:06:40Z", "nomarkolder", nil, false, true, "", false, "", "@1750000000.000000000"},
		{"fraction passes", "2025-06-15T15:06:40.5Z", "older", nil, false, true, "", false, "", "@1750000000.500000000"},
		{"unparsable answer", "2025-06-15T15:06:40Z", "junk", nil, true, false, "", false, "", "@1750000000.000000000"},
		{"probe fails", "2025-06-15T15:06:40Z", "", errors.New("exec failed"), true, false, "", false, "", "@1750000000.000000000"},
		{"no metadata", "", "newer", nil, true, false, "", false, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions := t.TempDir()
			if c.savedAt != "" {
				writeSavedMemorySave(t, sessions, c.savedAt)
			}
			m := &memoryManager{memProbe: c.probe, memErr: c.probeErr}
			keep, known, disp := containerMemoryNewer(m, "/home/code", sessions, "s1", "coi-abc-1", mustTool(t, "claude"))
			if keep != c.wantKeep || known != c.wantKnown {
				t.Errorf("containerMemoryNewer = %v, %v; want %v, %v", keep, known, c.wantKeep, c.wantKnown)
			}
			if disp.owner != c.wantOwner {
				t.Errorf("owner = %q, want %q", disp.owner, c.wantOwner)
			}
			if disp.newestKnown != c.wantNewestKnown {
				t.Errorf("newestKnown = %v, want %v", disp.newestKnown, c.wantNewestKnown)
			}
			if c.wantNewest == "" {
				if !disp.newest.IsZero() {
					t.Errorf("no newest expected, got %v", disp.newest)
				}
			} else if got := formatProbeTime(disp.newest); got != c.wantNewest {
				t.Errorf("newest = %s, want %s", got, c.wantNewest)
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

// A missing mark with newer memory keeps only when the saved metadata names
// this very container: the newer memory there can be this session's own
// (e.g. a container from before marks existed). Memory of another
// container's session cannot hold this session's turns, so it is restored.
func TestContainerMemoryNewer_NoMarkOtherContainerRestores(t *testing.T) {
	sessions := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sessions, "s1", ".claude", "projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := `{"session_id": "s1", "container_name": "coi-xyz-9", "saved_at": "2025-06-15T15:06:40Z"}`
	if err := os.WriteFile(filepath.Join(sessions, "s1", "metadata.json"), []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &memoryManager{memProbe: "nomark"}
	keep, known, _ := containerMemoryNewer(m, "/home/code", sessions, "s1", "coi-abc-1", mustTool(t, "claude"))
	if keep || !known {
		t.Errorf("containerMemoryNewer = %v, %v; want false, true", keep, known)
	}
}

// A tool without memory paths has nothing to compare: the check says restore
// and known, and never probes.
func TestContainerMemoryNewer_ToolWithoutMemoryPaths(t *testing.T) {
	m := &memoryManager{memProbe: "newer"}
	keep, known, _ := containerMemoryNewer(m, "/home/code", t.TempDir(), "s1", "coi-abc-1", mustTool(t, "pi"))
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
	keep, known, _ := containerMemoryNewer(m, "/home/code", sessions, bad, "coi-abc-1", mustTool(t, "claude"))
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
	keep, known, _ := containerMemoryNewer(m, "/home/code", sessions, "s1", "coi-abc-1", mustTool(t, "claude"))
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
				if strings.Contains(e, "rm -rf -- ") {
					t.Errorf("neither resume may clear the kept memory: %q", m.log)
				}
			}
		})
	}
}

// The mark write records the session id as the code user, in the tool's own
// mark file; an id that is not a safe token is refused before anything runs.
func TestMarkSessionInContainer(t *testing.T) {
	m := &memoryManager{}
	if err := markSessionInContainer(m, "/home/code", "s1", sessionMarkFile(mustTool(t, "claude"))); err != nil {
		t.Fatal(err)
	}
	if len(m.execs) != 1 || m.execs[0] != "printf %s s1 > /home/code/.coi-last-session.claude" {
		t.Errorf("mark exec = %q", m.execs)
	}
	if u := m.users[0]; u == nil || *u != container.CodeUID {
		t.Errorf("the mark must be written as the code user, got %v", u)
	}
	if err := markSessionInContainer(m, "/home/code", "bad;id", sessionMarkFile(mustTool(t, "claude"))); err == nil {
		t.Error("an unsafe session id must be refused")
	}
}

// Marks are per tool: a codex launch must not answer for claude's memory.
// The name embeds the config dir, with slashes collapsed so the file sits
// directly in the home.
func TestSessionMarkFilePerTool(t *testing.T) {
	if got := sessionMarkFile(mustTool(t, "claude")); got != ".coi-last-session.claude" {
		t.Errorf("claude mark = %q", got)
	}
	if got := sessionMarkFile(mustTool(t, "codex")); got == sessionMarkFile(mustTool(t, "claude")) {
		t.Errorf("codex must not share claude's mark: %q", got)
	}
	if strings.Contains(sessionMarkFile(mustTool(t, "codex")), "/") {
		t.Errorf("the mark name must not nest: %q", sessionMarkFile(mustTool(t, "codex")))
	}
}

// A tool without memory paths has no memory to own: the restore-path mark
// write leaves it alone.
func TestMarkMemoryOwner_SkipsToolWithoutMemoryPaths(t *testing.T) {
	m := &memoryManager{}
	st := &setupState{result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"}}
	st.opts.ResumeFromID = "s1"
	st.opts.Tool = mustTool(t, "pi")
	st.markMemoryOwner()
	if len(m.execs) != 0 {
		t.Errorf("a tool without memory paths gets no mark: %q", m.execs)
	}
}

// The mark phase records a new session only when the launch created the
// container: a reused container's mark belongs to whoever last cleared,
// restored or created it, and a resume's mark is written by its restore.
// Ephemeral launches, id-less ones, attaches and tools without memory leave
// the container alone.
func TestPhaseSessionMark(t *testing.T) {
	var logs []string
	m := &memoryManager{}
	newState := func(mut func(*setupState)) *setupState {
		st := &setupState{result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"}}
		st.opts.Persistent = true
		st.opts.SessionID = "s1"
		st.opts.Tool = mustTool(t, "claude")
		st.opts.Logger = func(s string) { logs = append(logs, s) }
		if mut != nil {
			mut(st)
		}
		return st
	}
	if _, err := newState(nil).phaseSessionMark(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(m.execs) != 1 || !strings.Contains(m.execs[0], "printf %s s1 > /home/code/.coi-last-session.claude") {
		t.Errorf("a created container must be marked for its new session, got %q", m.execs)
	}
	for name, mut := range map[string]func(*setupState){
		"reused container":   func(st *setupState) { st.skipLaunch = true },
		"ephemeral":          func(st *setupState) { st.opts.Persistent = false },
		"no id":              func(st *setupState) { st.opts.SessionID = "" },
		"resume":             func(st *setupState) { st.opts.ResumeFromID = "s1" },
		"tool without paths": func(st *setupState) { st.opts.Tool = mustTool(t, "pi") },
	} {
		if _, err := newState(mut).phaseSessionMark(t.Context()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(m.execs) != 1 {
		t.Errorf("only the created-container launch may mark: %q", m.execs)
	}
}

// The mark phase must stay wired into the setup pipeline: without it a
// created container is left unmarked, and a crash-resume there loses the
// clean attribution the mark gives.
func TestSetupPhasesIncludeSessionMark(t *testing.T) {
	st := &setupState{}
	found := false
	for _, p := range st.phases() {
		if p.Name() == "session-mark" {
			found = true
		}
	}
	if !found {
		t.Error("the setup pipeline must run the session-mark phase")
	}
}

// The probe is plain sh and find: run it on the host against trees with
// controlled mtimes — the mark (another session's, its id printed back,
// empty, missing, unreadable), a missing path, nothing newer, a newer file
// in a subdir, a newer file itself, a find that fails, and a fractional
// threshold (GNU findutils 4.10 compares fractions). A missing mark weighs
// the age alone: newer prints nomark, older prints nomarkolder; the caller
// decides on the metadata then.
func TestContainerMemoryNewerProbe(t *testing.T) {
	root := t.TempDir()
	mark := filepath.Join(root, sessionMarkFile(mustTool(t, "claude")))
	if err := os.WriteFile(mark, []byte("s1"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(root, "empty-mark")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other-mark")
	if err := os.WriteFile(other, []byte("sx"), 0o600); err != nil {
		t.Fatal(err)
	}
	backslash := filepath.Join(root, "backslash-mark")
	if err := os.WriteFile(backslash, []byte(`a\b`), 0o600); err != nil {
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
		noAge bool // the notowner line must carry no mtime at all
	}{
		{"mark names another session", []string{old}, other, threshold, "notowner sx ", false, false},
		{"mark empty names nobody", []string{fresh}, empty, threshold, "notowner  ", false, false},
		{"mark with a backslash", []string{old}, backslash, threshold, `notowner a\b `, false, false},
		{"mark missing, older memory", []string{old}, root + "/gone-mark", threshold, "nomarkolder", false, false},
		{"mark missing, newer memory", []string{fresh}, root + "/gone-mark", threshold, "nomark", false, false},
		{"mark unreadable", []string{old}, unreadable, threshold, "unknown", os.Getuid() == 0, false},
		{"missing path", []string{root + "/gone"}, mark, threshold, "older", false, false},
		{"nothing newer", []string{old}, mark, threshold, "older", false, false},
		{"newer in a subdir", []string{newer}, mark, threshold, "newer", false, false},
		{"newer file itself", []string{fresh}, mark, threshold, "newer", false, false},
		{"old then newer", []string{old, fresh}, mark, threshold, "newer", false, false},
		{"unreadable dir", []string{broken}, mark, threshold, "unknown", os.Getuid() == 0, false},
		{"unreadable dir hides the age", []string{broken}, other, threshold, "notowner sx", os.Getuid() == 0, true},
		{"missing path beside an existing one", []string{root + "/gone", old}, other, threshold, "notowner sx 1600000000.", false, false},
		{"missing path names no age", []string{root + "/gone"}, other, threshold, "notowner sx", false, true},
		{"fraction: .3 newer than .2", []string{frac}, mark, time.Unix(1750000000, 200000000), "newer", false, false},
		{"fraction: .3 not newer than .5", []string{frac}, mark, time.Unix(1750000000, 500000000), "older", false, false},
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
			got := strings.TrimSpace(string(out))
			if c.noAge {
				// find failed (or found nothing) on another owner's memory:
				// no mtime may be printed, so the caller cannot mistake a
				// partly unreadable memory for a dated one.
				if got != c.want {
					t.Errorf("probe = %q, want %q with no mtime", got, c.want)
				}
				return
			}
			if strings.HasPrefix(c.want, "notowner") {
				// notowner prints the mark and the newest mtime: the mark
				// must travel intact (the backslash especially) and the
				// trailing field must be an mtime the caller can parse.
				if !strings.HasPrefix(got, c.want) {
					t.Errorf("probe = %q, want prefix %q", got, c.want)
				}
				f := strings.Fields(got)
				if _, ok := parseProbeMtime(f[len(f)-1]); !ok {
					t.Errorf("probe must end in a parseable mtime: %q", got)
				}
				return
			}
			if got != c.want {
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
			st.opts.SessionID = "s9"
			st.opts.ResumeFromID = c.resumeID
			st.opts.Logger = func(string) {}

			if _, err := st.phaseSetupCLIConfig(t.Context()); err != nil {
				t.Fatalf("phaseSetupCLIConfig: %v", err)
			}
			rm := false
			for _, e := range m.execs {
				if strings.Contains(e, "rm -rf -- ") && strings.Contains(e, "/home/code/.claude/projects") {
					rm = true
				}
			}
			if rm != c.wantRm {
				t.Errorf("memory removed = %v, want %v; execs: %q", rm, c.wantRm, m.execs)
			}
			// The clear records the new session as the memory's owner, in
			// the same exec that erased the old owner's claim.
			marked := false
			for _, e := range m.execs {
				if strings.Contains(e, "rm -rf -- ") &&
					strings.HasSuffix(e, " && printf %s s9 > /home/code/.coi-last-session.claude") {
					marked = true
				}
			}
			if marked != (c.wantRm && c.tool == "claude") {
				t.Errorf("clear marked for the new session = %v; execs: %q", marked, m.execs)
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
