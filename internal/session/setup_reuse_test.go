package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/tool"
)

// fakeDirProbe is a minimal containerCommandRunner: it records the command and
// returns success/failure to stand in for the marker-check's exit status.
type fakeDirProbe struct {
	seeded bool
	gotCmd string
}

func (f *fakeDirProbe) ExecCommand(cmd string, _ container.ExecCommandOptions) (string, error) {
	f.gotCmd = cmd
	if f.seeded {
		return "", nil
	}
	return "", fmt.Errorf("exit status 1") // marker absent
}

// toolConfigSeeded must key off the tool's ESSENTIAL config files, not the
// dir's existence or content — the base image pre-creates the config dirs and
// agent installers can leave unrelated files in them, so an existence/content
// check would wrongly report a tool already-configured and skip reuse-seeding
// (#708 follow-up).
func TestToolConfigSeeded(t *testing.T) {
	c, err := tool.Get("claude")
	if err != nil {
		t.Fatalf("tool.Get: %v", err)
	}
	tcf, ok := c.(tool.ToolWithConfigDirFiles)
	if !ok {
		t.Fatal("claude should implement ToolWithConfigDirFiles")
	}

	t.Run("seeded when an essential file exists", func(t *testing.T) {
		fp := &fakeDirProbe{seeded: true}
		if !toolConfigSeeded(fp, "/home/code", tcf) {
			t.Error("want seeded=true when an essential config file exists")
		}
		// It must test the tool's essential files (not `test -d`/`ls -A`, which
		// the pre-created dirs / installer files would fool).
		for _, f := range tcf.EssentialConfigFiles() {
			if !strings.Contains(fp.gotCmd, "test -f /home/code/.claude/"+f) {
				t.Errorf("probe must test essential file %q, got %q", f, fp.gotCmd)
			}
		}
		if strings.Contains(fp.gotCmd, "test -d") || strings.Contains(fp.gotCmd, "ls -A") {
			t.Errorf("probe must not be a dir existence/content check: %q", fp.gotCmd)
		}
	})

	t.Run("not seeded when no essential file exists", func(t *testing.T) {
		fa := &fakeDirProbe{seeded: false}
		if toolConfigSeeded(fa, "/home/code", tcf) {
			t.Error("want seeded=false when no essential config file is present")
		}
	})
}

// stoppedLeftoverFake is a stopped container created at created whose config
// dir holds files; it records the pull and delete calls in order
type stoppedLeftoverFake struct {
	container.ContainerManager
	files      map[string]string
	pullErr    error
	created    time.Time
	createdErr error
	calls      []string
}

func (f *stoppedLeftoverFake) CreatedAt() (time.Time, error) { return f.created, f.createdErr }

// The real manager must satisfy creationTimeReader, or no leftover is saved.
var _ creationTimeReader = (*container.Manager)(nil)

func (f *stoppedLeftoverFake) Exists() (bool, error)  { return true, nil }
func (f *stoppedLeftoverFake) Running() (bool, error) { return false, nil }

func (f *stoppedLeftoverFake) PullDirectory(containerPath, localPath string) error {
	f.calls = append(f.calls, "pull")
	if f.pullErr != nil {
		return f.pullErr
	}
	return (&savePullFake{files: f.files}).PullDirectory(containerPath, localPath)
}

func (f *stoppedLeftoverFake) Delete(_ bool) error {
	f.calls = append(f.calls, "delete")
	return nil
}

// writeLeftoverSession saves session id with a saved config dir holding
// content and metadata naming containerName, saved at savedAt
func writeLeftoverSession(t *testing.T, sessions, id, containerName, savedAt, content string) {
	t.Helper()
	writeSavedCopy(t, filepath.Join(sessions, id, ".claude"), content)
	writeSessionSavedAt(t, sessions, id, containerName, savedAt)
}

// writeSessionSavedAt writes the metadata of session id under sessions,
// naming containerName and saved at savedAt, with profile work and
// workspace /w.
func writeSessionSavedAt(t *testing.T, sessions, id, containerName, savedAt string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(sessions, id), 0o755); err != nil {
		t.Fatal(err)
	}
	m := SessionMetadata{SessionID: id, ContainerName: containerName, ProfileName: "work", Workspace: "/w", SavedAt: savedAt}
	if err := saveMetadata(filepath.Join(sessions, id, "metadata.json"), m); err != nil {
		t.Fatal(err)
	}
}

// reconcileStoppedLeftover runs the reconcile phase of an ephemeral launch
// resuming resumeID over mgr
func reconcileStoppedLeftover(t *testing.T, sessions, resumeID string, mgr container.ContainerManager) error {
	t.Helper()
	fakeLimitsIncusCases(t, "coi-leftover-1", "config: {}\ndevices: {}\n", "STOPPED", "")
	st := &setupState{
		opts:   SetupOptions{ResumeFromID: resumeID, SessionsDir: sessions, Tool: tool.NewClaude(), Logger: func(string) {}},
		result: &SetupResult{Manager: mgr, ContainerName: "coi-leftover-1"},
	}
	_, err := st.phaseReconcileExisting(context.Background())
	return err
}

func TestPhaseReconcileExisting_ResumeSavesStoppedLeftoverBeforeDelete(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}}

	if err := reconcileStoppedLeftover(t, sessions, "abc", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "pull,delete" {
		t.Errorf("calls = %s, want pull,delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "latest")
	m, err := LoadSessionMetadata(filepath.Join(sessions, "abc", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if m.ProfileName != "work" || m.Workspace != "/w" || m.ContainerName != "coi-leftover-1" {
		t.Errorf("metadata = %+v, want the session's profile, workspace and container kept", m)
	}
}

func TestPhaseReconcileExisting_ResumeSavesAnotherSessionsLeftoverIntoIt(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	// The newer session's id sorts first, so a last-listed-wins pick fails.
	writeLeftoverSession(t, sessions, "zzz", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
	writeLeftoverSession(t, sessions, "aaa", "coi-leftover-1", "2026-11-22T11:00:00Z", "other")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}}

	if err := reconcileStoppedLeftover(t, sessions, "zzz", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "pull,delete" {
		t.Errorf("calls = %s, want pull,delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "zzz", ".claude"), "old")
	assertSavedCopy(t, filepath.Join(sessions, "aaa", ".claude"), "latest")
}

func TestPhaseReconcileExisting_ResumeSavesAnotherToolsLeftoverIntoIt(t *testing.T) {
	// Container names have no tool part; "abc" also covers the same id.
	for _, id := range []string{"def", "abc"} {
		t.Run("codex session "+id, func(t *testing.T) {
			sessions := filepath.Join(t.TempDir(), "sessions-claude")
			codexSessions := filepath.Join(filepath.Dir(sessions), "sessions-codex")
			writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
			writeLeftoverSession(t, codexSessions, id, "coi-leftover-1", "2026-11-22T11:00:00Z", "other")
			mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}}

			if err := reconcileStoppedLeftover(t, sessions, "abc", mgr); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(mgr.calls, ","); got != "pull,delete" {
				t.Errorf("calls = %s, want pull,delete", got)
			}
			assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "old")
			assertSavedCopy(t, filepath.Join(codexSessions, id, ".codex"), "latest")
		})
	}
}

func TestPhaseReconcileExisting_ResumeSkipsLeftoverNoSessionNames(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	// Resumed onto another slot (--slot): no metadata names coi-leftover-1.
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-2", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}}

	if err := reconcileStoppedLeftover(t, sessions, "abc", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "delete" {
		t.Errorf("calls = %s, want delete only", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "old")
}

func TestPhaseReconcileExisting_ResumeKeepsLeftoverWhenSaveFails(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{pullErr: errors.New("permission denied")}

	err := reconcileStoppedLeftover(t, sessions, "abc", mgr)
	if err == nil || !strings.Contains(err.Error(), "leaving it in place") {
		t.Fatalf("err = %v, want a failed save that keeps the container", err)
	}
	if got := strings.Join(mgr.calls, ","); got != "pull" {
		t.Errorf("calls = %s, want pull and no delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "old")
}

func TestPhaseReconcileExisting_NewSessionSavesStoppedLeftoverBeforeDelete(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}}

	if err := reconcileStoppedLeftover(t, sessions, "", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "pull,delete" {
		t.Errorf("calls = %s, want pull,delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "latest")
	m, err := LoadSessionMetadata(filepath.Join(sessions, "abc", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if m.ProfileName != "work" || m.Workspace != "/w" || m.ContainerName != "coi-leftover-1" {
		t.Errorf("metadata = %+v, want the session's profile, workspace and container kept", m)
	}
}

func TestPhaseReconcileExisting_NewSessionDeletesLeftoverNoSessionNames(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-2", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}}

	if err := reconcileStoppedLeftover(t, sessions, "", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "delete" {
		t.Errorf("calls = %s, want delete only", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "old")
}

func TestPhaseReconcileExisting_NewSessionLogsFailedLeftoverSave(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{pullErr: errors.New("permission denied")}
	sl := logger.New("coi-leftover-1", t.TempDir())
	var logged []string
	st := &setupState{
		opts:   SetupOptions{SessionsDir: sessions, Tool: tool.NewClaude(), Logger: func(msg string) { logged = append(logged, msg) }},
		result: &SetupResult{Manager: mgr, ContainerName: "coi-leftover-1", Logger: sl},
	}

	if _, err := st.phaseReconcileExisting(context.Background()); err != nil {
		t.Fatalf("err = %v, want the launch to go on", err)
	}
	if got := strings.Join(mgr.calls, ","); got != "pull,delete" {
		t.Errorf("calls = %s, want pull,delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "old")
	const want = "failed to save session data of session abc from stopped container coi-leftover-1 before deleting it (failed to pull .claude directory: permission denied)"
	if !strings.Contains(strings.Join(logged, "\n"), want) {
		t.Errorf("logged = %q, want %q", logged, want)
	}
	if err := sl.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(sl.OutPath())
	if err != nil || !strings.Contains(string(b), "[setup] Warning: "+want) {
		t.Errorf("session log = %q, %v, want %q", b, err, want)
	}
}

// created parses an RFC 3339 time for a test
func created(t *testing.T, value string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func TestPhaseReconcileExisting_LeftoverCreatedAfterNewestSaveIsNotSaved(t *testing.T) {
	// Its own session's setup failed (no metadata), or it was resumed on
	// another slot: only an older session names the container.
	for _, resumeID := range []string{"", "aaa"} {
		t.Run("resume "+resumeID, func(t *testing.T) {
			sessions := filepath.Join(t.TempDir(), "sessions-claude")
			writeLeftoverSession(t, sessions, "aaa", "coi-leftover-1", "2026-11-20T10:00:00Z", "A-history")
			mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "B-fresh"}, created: created(t, "2026-11-21T09:00:00Z")}
			var logged []string
			st := &setupState{
				opts:   SetupOptions{ResumeFromID: resumeID, SessionsDir: sessions, Tool: tool.NewClaude(), Logger: func(msg string) { logged = append(logged, msg) }},
				result: &SetupResult{Manager: mgr, ContainerName: "coi-leftover-1"},
			}

			if _, err := st.phaseReconcileExisting(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(mgr.calls, ","); got != "delete" {
				t.Errorf("calls = %s, want delete only", got)
			}
			assertSavedCopy(t, filepath.Join(sessions, "aaa", ".claude"), "A-history")
			if want := "created after session aaa last saved"; !strings.Contains(strings.Join(logged, "\n"), want) {
				t.Errorf("logged = %q, want %q", logged, want)
			}
		})
	}
}

func TestPhaseReconcileExisting_LeftoverCreatedInAWholeSecondSaveIsSaved(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}, created: created(t, "2026-11-22T10:00:00.9Z")}

	if err := reconcileStoppedLeftover(t, sessions, "", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "pull,delete" {
		t.Errorf("calls = %s, want pull,delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "latest")
}

func TestPhaseReconcileExisting_LeftoverCreatedAfterSubSecondSaveIsNotSaved(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00.3Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "fresh"}, created: created(t, "2026-11-22T10:00:00.9Z")}

	if err := reconcileStoppedLeftover(t, sessions, "", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "delete" {
		t.Errorf("calls = %s, want delete only", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "old")
}

func TestPhaseReconcileExisting_LeftoverCreatedBeforeSubSecondSaveIsSaved(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00.9Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}, created: created(t, "2026-11-22T10:00:00.3Z")}

	if err := reconcileStoppedLeftover(t, sessions, "", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "pull,delete" {
		t.Errorf("calls = %s, want pull,delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "latest")
}

func TestPhaseReconcileExisting_LeftoverCreationUnknownIsNotSaved(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}, createdErr: errors.New("incus query failed")}

	if err := reconcileStoppedLeftover(t, sessions, "", mgr); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(mgr.calls, ","); got != "delete" {
		t.Errorf("calls = %s, want delete only", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "old")
}

func TestPhaseReconcileExisting_ResumeKeepsLeftoverWhenCreationUnknown(t *testing.T) {
	sessions := filepath.Join(t.TempDir(), "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-leftover-1", "2026-11-22T10:00:00Z", "old")
	mgr := &stoppedLeftoverFake{files: map[string]string{"history.jsonl": "latest"}, createdErr: errors.New("incus query failed")}

	err := reconcileStoppedLeftover(t, sessions, "abc", mgr)
	if err == nil || !strings.Contains(err.Error(), "leaving it in place") || !strings.Contains(err.Error(), "incus query failed") {
		t.Fatalf("err = %v, want a failed save that keeps the container", err)
	}
	if len(mgr.calls) != 0 {
		t.Errorf("calls = %v, want no pull and no delete", mgr.calls)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "old")
}

// ExecScript records the script like ExecCommand: a guest script travels on
// stdin, the tests inspect the same text.
func (f *fakeDirProbe) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	return f.ExecCommand(script, opts)
}

// maskDevices is the config of a container with one secret mask.
const maskDevices = "config: {}\ndevices:\n  mask-1:\n    path: /workspace/.env\n    source: /masks/empty-file\n    type: disk\n"

// A launch neither resumes a frozen container without setting its secret masks
// again nor deletes it: it names the command that resumes it.
func TestPhaseReconcileExisting_RefusesFrozenWithMasks(t *testing.T) {
	for name, opts := range map[string]SetupOptions{
		"coi-frozen-leftover-1": {},
		"coi-frozen-reuse-1":    {Persistent: true},
		"coi-frozen-explicit-1": {ContainerName: "coi-frozen-explicit-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakeLimitsIncusCases(t, name, maskDevices, "FROZEN", "")
			opts.Logger = func(string) {}
			st := &setupState{opts: opts, result: &SetupResult{Manager: container.NewManager(name), ContainerName: name}}
			teardown, err := st.phaseReconcileExisting(t.Context())
			if err == nil || !strings.Contains(err.Error(), "coi unfreeze "+name) || teardown != nil {
				t.Errorf("err = %v, teardown = %v, want the refusal that names coi unfreeze", err, teardown != nil)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start "+name) || strings.Contains(string(b), "delete "+name) || strings.Contains(string(b), "config device") {
				t.Errorf("the frozen container was changed, started or deleted:\n%s", b)
			}
		})
	}
}

func TestRefuseFrozenWithMasks(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for name, tt := range map[string]struct {
		config, status string
		want           string
	}{
		"refuse-stopped":    {maskDevices, "STOPPED", ""},
		"refuse-no-masks":   {"config: {}\ndevices: {}\n", "FROZEN", ""},
		"refuse-frozen":     {maskDevices, "FROZEN", "coi unfreeze refuse-frozen"},
		"refuse-unreadable": {maskDevices, "", "failed to check"},
	} {
		cases := ""
		if tt.status == "" {
			cases = `  *"list "*) exit 1 ;;
`
		}
		fakeLimitsIncusCases(t, name, tt.config, tt.status, cases)
		err := RefuseFrozenWithMasks(name)
		if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tt.want)
		}
	}
}
