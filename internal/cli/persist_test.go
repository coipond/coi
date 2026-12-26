package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
)

func TestPersistCommand_SetsPersistentKey(t *testing.T) {
	sessionsDir := useTopHome(t)
	writeSavedSession(t, sessionsDir, "s1", "coi-aaaaaaaa-1", "/home/u/proj", false)
	logPath := fakePersistIncus(t, "coi-aaaaaaaa-1", "")

	if err := persistCommand(persistCmd, []string{"coi-aaaaaaaa-1"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config set coi-aaaaaaaa-1 user.coi.persistent=true") {
		t.Errorf("want user.coi.persistent=true set on the container; calls:\n%s", b)
	}
	if !strings.Contains(string(b), "config set coi-aaaaaaaa-1 ephemeral=false --property") {
		t.Errorf("want the Incus ephemeral property cleared; calls:\n%s", b)
	}
	md, err := session.LoadSessionMetadata(filepath.Join(sessionsDir, "s1", "metadata.json"))
	if err != nil || !md.Persistent {
		t.Errorf("metadata persistent = %v (err %v); want true", md.Persistent, err)
	}
}

// fakePersistIncus puts an `incus` on PATH that lists name, answers
// `config get` for the persistent key with key, and logs its calls. The key
// ERR fails the read as an unreachable daemon does.
func fakePersistIncus(t *testing.T, name, key string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\ncase \"$*\" in\n" +
		"  *\"config get \"*) if [ \"" + key + "\" = ERR ]; then echo \"Error: The incus daemon doesn't appear to be started (socket path: /x)\" >&2; exit 1; fi; echo " + key + " ;;\n" +
		"  *\"list \"*) echo " + name + " ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// A container started with another tool's profile has its metadata in that
// tool's sessions dir.
func TestPersistCommand_FindsOtherToolMetadata(t *testing.T) {
	useTopHome(t)
	codexDir := session.GetSessionsDir(filepath.Join(os.Getenv("HOME"), ".coi"), tool.NewCodex())
	writeSavedSession(t, codexDir, "s1", "coi-bbbbbbbb-1", "/home/u/proj", false)
	logPath := fakePersistIncus(t, "coi-bbbbbbbb-1", "")

	if err := persistCommand(persistCmd, []string{"coi-bbbbbbbb-1"}); err != nil {
		t.Fatal(err)
	}
	md, err := session.LoadSessionMetadata(filepath.Join(codexDir, "s1", "metadata.json"))
	if err != nil || !md.Persistent {
		t.Errorf("codex metadata persistent = %v (err %v); want true", md.Persistent, err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config set coi-bbbbbbbb-1 user.coi.persistent=true") {
		t.Errorf("want user.coi.persistent=true set on the container; calls:\n%s", b)
	}
}

// Without any session metadata the container key alone is set.
func TestPersistCommand_NoMetadataSetsKey(t *testing.T) {
	useTopHome(t)
	logPath := fakePersistIncus(t, "coi-cccccccc-1", "")

	if err := persistCommand(persistCmd, []string{"coi-cccccccc-1"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config set coi-cccccccc-1 user.coi.persistent=true") {
		t.Errorf("want user.coi.persistent=true set on the container; calls:\n%s", b)
	}
}

// A launch without [container] persistent in config inherits a key set by
// `coi persist`; an explicit config value wins and skips the read; a key
// that cannot be read stops the launch instead of risking the container.
func TestInheritPersistedContainer(t *testing.T) {
	no := false
	for _, tt := range []struct {
		name     string
		cfg      *bool
		key      string
		want     bool
		wantRead bool
		wantErr  bool
	}{
		{name: "unset config, marked", key: "true", want: true, wantRead: true},
		{name: "unset config, not marked", key: "false", wantRead: true},
		{name: "explicit false wins", cfg: &no, key: "true"},
		{name: "unreadable mark", key: "ERR", wantRead: true, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakePersistIncus(t, "coi-dddddddd-1", tt.key)
			a := &App{cfg: &config.Config{}}
			a.cfg.Container.Persistent = tt.cfg
			err := a.inheritPersistedContainer("coi-dddddddd-1")
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "coi-dddddddd-1") {
					t.Fatalf("err = %v, want one naming the container", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if a.persistent != tt.want {
				t.Errorf("persistent = %v, want %v", a.persistent, tt.want)
			}
			b, _ := os.ReadFile(logPath)
			if read := strings.Contains(string(b), "config get "); read != tt.wantRead {
				t.Errorf("key read = %v, want %v; calls:\n%s", read, tt.wantRead, b)
			}
		})
	}
}

// fakeSlotIncus puts an `incus` on PATH whose `incus list` prints rows
// ("name,STATUS,user.coi.persistent" lines) and whose `config get` of a
// container answers its third column. The column ERR fails the read as an
// unreachable daemon does. Every call is logged, so a test can assert what
// the launch did NOT do.
func fakeSlotIncus(t *testing.T, rows string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	rowsPath := filepath.Join(dir, "rows")
	logPath = filepath.Join(dir, "calls")
	if err := os.WriteFile(rowsPath, []byte(rows), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\ncase \"$*\" in\n" +
		"  *\" list \"*\"--columns=n\") cut -d, -f1 " + rowsPath + " ;;\n" +
		"  *\" list \"*) cat " + rowsPath + " ;;\n" +
		"  *\" config get \"*) v=$(grep \"^$5,\" " + rowsPath + " | cut -d, -f3); if [ \"$v\" = ERR ]; then echo \"Error: The incus daemon doesn't appear to be started (socket path: /x)\" >&2; exit 1; fi; echo \"$v\" ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// Each slot source of `coi shell` and `coi run` inherits a stopped container
// marked persistent; an explicit [container] persistent = false wins; a slot
// whose mark cannot be read stops the launch with an error naming the
// container, before any delete.
func TestChooseSlot_InheritsMarkedContainer(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	workspace := "/home/u/slots"
	slot1 := session.ContainerName(workspace, "", 1)
	no := false
	for _, tt := range []struct {
		name           string
		run            bool
		slot, resume   int
		cfg            *bool
		rows           string
		want           int
		wantPersistent bool
		wantErr        bool
	}{
		{name: "shell auto", rows: slot1 + ",STOPPED,true\n", want: 1, wantPersistent: true},
		{name: "shell auto, explicit false", cfg: &no, rows: slot1 + ",STOPPED,true\n", want: 2},
		{name: "shell auto, not marked", rows: slot1 + ",STOPPED,false\n", want: 2},
		{name: "shell --slot", slot: 1, rows: slot1 + ",STOPPED,true\n", want: 1, wantPersistent: true},
		{name: "shell --slot, not marked", slot: 1, rows: slot1 + ",STOPPED,false\n", want: 1},
		{name: "shell --slot, no container", slot: 1, rows: "", want: 1},
		{name: "shell --slot, unreadable mark", slot: 1, rows: slot1 + ",STOPPED,ERR\n", wantErr: true},
		{name: "shell resume slot", resume: 1, rows: slot1 + ",STOPPED,true\n", want: 1, wantPersistent: true},
		{name: "shell resume slot, unreadable mark", resume: 1, rows: slot1 + ",STOPPED,ERR\n", wantErr: true},
		{name: "run auto", run: true, rows: slot1 + ",STOPPED,true\n", want: 1, wantPersistent: true},
		{name: "run auto, explicit false", run: true, cfg: &no, rows: slot1 + ",STOPPED,true\n", want: 2},
		{name: "run --slot", run: true, slot: 1, rows: slot1 + ",STOPPED,true\n", want: 1, wantPersistent: true},
		{name: "run --slot, unreadable mark", run: true, slot: 1, rows: slot1 + ",STOPPED,ERR\n", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeSlotIncus(t, tt.rows)
			a := &App{cfg: &config.Config{}, slot: tt.slot}
			a.cfg.Container.Persistent = tt.cfg
			var got int
			var err error
			if tt.run {
				got, err = a.chooseRunSlot(workspace)
			} else {
				got, err = a.chooseShellSlot(workspace, tt.resume)
			}
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), slot1) {
					t.Fatalf("err = %v, want one naming %s", err, slot1)
				}
				if got := ExitCodeFor(err); got != ExitIncusUnavailable {
					t.Errorf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
				}
				b, _ := os.ReadFile(logPath)
				if strings.Contains(string(b), "delete") {
					t.Errorf("the failed slot choice deleted a container; calls:\n%s", b)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want || a.persistent != tt.wantPersistent {
				t.Errorf("slot %d, persistent %v; want %d, %v", got, a.persistent, tt.want, tt.wantPersistent)
			}
		})
	}
}

// endRunManager records how the run teardown ends the container.
type endRunManager struct {
	container.ContainerManager
	deleted, stopped, stopFails, alreadyStopped, stoppedErr bool
	stopForce                                               bool
}

func (m *endRunManager) Delete(bool) error { m.deleted = true; return nil }
func (m *endRunManager) Stop(force bool) error {
	m.stopForce = force
	if m.stopFails {
		return errors.New("incus: daemon unreachable")
	}
	m.stopped = true
	return nil
}
func (m *endRunManager) Running() (bool, error) { return true, nil }
func (m *endRunManager) Stopped() (bool, error) {
	if m.stoppedErr {
		return false, errors.New("incus: daemon unreachable")
	}
	return m.alreadyStopped, nil
}

// The run teardown keeps a container `coi persist` marked during the run.
// One whose mark cannot be read is stopped, not deleted: deleting on an
// unreadable mark could destroy a kept container, and leaving it up would
// leave it without the run's firewall rules. Only a positively-stopped
// container is skipped — a frozen one is force-stopped, because a plain
// stop unfreezes it first — and the warning says the stop keeps it only if
// `coi persist` marked it (Incus deletes an ephemeral one on stop) and
// never claims a stop that failed or was already done.
func TestEndRunContainer(t *testing.T) {
	for _, tt := range []struct {
		name           string
		persistent     bool
		status, key    string
		stopFails      bool
		alreadyStopped bool
		stoppedErr     bool
		wantDelete     bool
		wantStopped    bool
		wantForce      bool
		wantWarn       string
		deny           string
	}{
		{name: "ephemeral run", status: "RUNNING", key: "false", wantDelete: true},
		{name: "persisted during the run", status: "RUNNING", key: "true", wantStopped: true},
		{name: "persistent run", persistent: true, status: "RUNNING", key: "true", wantStopped: true},
		{
			name: "mark unreadable", status: "RUNNING", key: "ERR", wantStopped: true, wantForce: true,
			wantWarn: "the container was stopped; it is kept only if 'coi persist' marked it",
		},
		{
			name: "mark unreadable, frozen", status: "FROZEN", key: "ERR", wantStopped: true, wantForce: true,
			wantWarn: "the container was stopped; it is kept only if 'coi persist' marked it",
		},
		{
			name: "mark unreadable, stop fails", status: "RUNNING", key: "ERR", stopFails: true, wantForce: true,
			wantWarn: "the container may still be running and could not be stopped (incus: daemon unreachable); stop it with 'coi container stop coi-run-1'",
			deny:     "was stopped",
		},
		{
			name: "mark unreadable, already stopped", status: "STOPPED", key: "ERR", alreadyStopped: true,
			wantWarn: "the container is stopped; it is kept only if 'coi persist' marked it",
			deny:     "could not be stopped",
		},
		{
			name: "mark unreadable, state unreadable", status: "RUNNING", key: "ERR", stoppedErr: true, stopFails: true, wantForce: true,
			wantWarn: "may still be running and could not be stopped",
			deny:     "is stopped",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeSlotIncus(t, "coi-run-1,"+tt.status+","+tt.key+"\n")
			mgr := &endRunManager{stopFails: tt.stopFails, alreadyStopped: tt.alreadyStopped, stoppedErr: tt.stoppedErr}
			a := &App{cfg: &config.Config{}, persistent: tt.persistent}
			out := captureOutput(t, &os.Stderr, func() {
				a.endRunContainer(mgr, "coi-run-1", true)
			})
			if mgr.deleted != tt.wantDelete || mgr.stopped != tt.wantStopped || mgr.stopForce != tt.wantForce {
				t.Errorf("deleted %v, stopped %v (force %v); want deleted %v, stopped %v (force %v)",
					mgr.deleted, mgr.stopped, mgr.stopForce, tt.wantDelete, tt.wantStopped, tt.wantForce)
			}
			if tt.wantWarn != "" && !strings.Contains(out, tt.wantWarn) {
				t.Errorf("warning %q missing; stderr:\n%s", tt.wantWarn, out)
			}
			if tt.deny != "" && strings.Contains(out, tt.deny) {
				t.Errorf("stderr claims %q; stderr:\n%s", tt.deny, out)
			}
		})
	}
}
