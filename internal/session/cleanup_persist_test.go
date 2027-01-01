package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/tool"
)

// cleanupStoppedSession runs an ephemeral session's Cleanup on a stopped
// container whose user.coi.persistent key is key, saving a codex session.
// The key ERR fails the mark read as an unreachable daemon does instead of
// answering from the keys file. It returns the logged incus calls, Cleanup's
// log lines, the network teardown count and the saved metadata.
func cleanupStoppedSession(t *testing.T, key string) (calls, logs string, teardowns int, md *SessionMetadata) {
	t.Helper()
	name := "coi-persisted-cleanup-1"
	files := map[string]string{filepath.Join("home", ".codex", "config.toml"): "x"}
	var logPath string
	if key == "ERR" {
		logPath = fakeLimitsIncusCases(t, name, "", "STOPPED",
			`  *"config get "*) echo "Error: The incus daemon doesn't appear to be started (socket path: /x)" >&2; exit 1 ;;
`)
	} else {
		logPath = fakeLimitsIncusStatus(t, name, "", "STOPPED")
		files[filepath.Join("keys", "user.coi.persistent")] = key
	}
	dir := filepath.Dir(logPath)
	writeFakeIncusFiles(t, dir, files)
	sessionsDir := t.TempDir()
	fake := &fakeNetworkManager{}
	var lines []string
	err := Cleanup(CleanupOptions{
		ContainerName:  name,
		SessionID:      "s1",
		Persistent:     false,
		SaveSession:    true,
		SessionsDir:    sessionsDir,
		Tool:           tool.NewCodex(),
		NetworkManager: fake,
		Logger:         func(msg string) { lines = append(lines, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	md, err = LoadSessionMetadata(filepath.Join(sessionsDir, "s1", "metadata.json"))
	if err != nil {
		t.Fatalf("no saved metadata: %v\nlog:\n%s", err, strings.Join(lines, "\n"))
	}
	return string(b), strings.Join(lines, "\n"), fake.teardownCalls, md
}

// writeFakeIncusFiles puts files (fake-dir-relative path to content) under
// the fake incus log dir: keys/ answers `config get`, home/ is streamed as a
// save's tar pull.
func writeFakeIncusFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// `coi persist` on a running ephemeral session sets the key; the session's
// own cleanup after a poweroff must keep the container and save the
// metadata as persistent, so --resume inherits it.
func TestCleanup_KeepsContainerConvertedByPersist(t *testing.T) {
	calls, logs, teardowns, md := cleanupStoppedSession(t, "true")
	if strings.Contains(calls, "delete ") {
		t.Errorf("container deleted after coi persist; calls:\n%s", calls)
	}
	if teardowns != 0 {
		t.Errorf("network torn down %d times for a kept container", teardowns)
	}
	if !strings.Contains(logs, "Container kept (stopped)") {
		t.Errorf("want the kept (stopped) message; log:\n%s", logs)
	}
	if !md.Persistent {
		t.Error("saved metadata persistent = false; want true")
	}
}

// The kept-stopped message repeats the profile the session ran under, except
// one that came only from [defaults]: the next launch applies that on its own.
// The launch that repeats it names the container, because a plain `coi shell`
// restarts the lowest stopped container marked persistent in the workspace and
// only while [container] persistent is not false: with `persistent = false`
// (the fake models `coi persist` against it) it takes the next free slot and
// leaves the kept one stopped, and with two kept containers it restarts the
// lower slot, which may be another session's. The command is never a resume: a
// resume deletes the container in the `persistent = false` state, and the tool
// refuses a resume of a session that never held a conversation. Every form
// runs in the workspace, whose protected paths and profiles the launch reads.
// Without a profile the text stays as it is.
func TestCleanup_PersistentKeptCommandCarriesProfile(t *testing.T) {
	for i, tc := range []struct {
		name        string
		profile     string
		fromDefault bool
		fromResume  bool
		want        string
	}{
		{"no profile", "", false, false, "run 'coi shell' in this workspace to start it again"},
		{"chosen profile", "work", false, false, "run 'coi shell --container %s --profile work' in this workspace to start it again"},
		{"profile is shell-quoted", "my work", false, false, "run 'coi shell --container %s --profile 'my work'' in this workspace to start it again"},
		{"[defaults] profile", "work", true, false, "run 'coi shell' in this workspace to start it again"},
		{"remembered profile", "work", false, true, "run 'coi shell --container %s --profile work' in this workspace to start it again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("coi-0000000%d-1", i)
			want := tc.want
			if strings.Contains(want, "%s") {
				want = fmt.Sprintf(want, name)
			}
			logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
			writeFakeIncusFiles(t, filepath.Dir(logPath), map[string]string{
				filepath.Join("keys", "user.coi.persistent"):   "true",
				filepath.Join("home", ".codex", "config.toml"): "x",
			})
			var lines []string
			err := Cleanup(CleanupOptions{
				ContainerName:      name,
				SessionID:          "s1",
				SaveSession:        true,
				SessionsDir:        t.TempDir(),
				Tool:               tool.NewCodex(),
				ProfileName:        tc.profile,
				ProfileFromDefault: tc.fromDefault,
				ProfileFromResume:  tc.fromResume,
				Logger:             func(msg string) { lines = append(lines, msg) },
			})
			if err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			logs := strings.Join(lines, "\n")
			if !strings.Contains(logs, want) {
				t.Errorf("missing %q in:\n%s", want, logs)
			}
			if strings.Contains(logs, "coi shell --resume") {
				t.Errorf("the kept message must not print a resume command:\n%s", logs)
			}
		})
	}
}

// A container whose name is not of the slot form cannot be one of the
// workspace's slots, so no plain launch in the workspace restarts it: the kept
// message names the container, with or without a profile. It still says in
// this workspace: a --container launch reads the protected paths, the project
// config and the profiles from the directory it starts in.
func TestCleanup_PersistentKeptCommandNamesForeignContainer(t *testing.T) {
	for _, tc := range []struct {
		name        string
		profile     string
		fromDefault bool
		want        string
	}{
		{"no profile", "", false, "run 'coi shell --container coi-custom' in this workspace to start it again"},
		{"chosen profile", "work", false, "run 'coi shell --container coi-custom --profile work' in this workspace to start it again"},
		{"[defaults] profile", "work", true, "run 'coi shell --container coi-custom' in this workspace to start it again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeLimitsIncusStatus(t, "coi-custom", "", "STOPPED")
			writeFakeIncusFiles(t, filepath.Dir(logPath), map[string]string{
				filepath.Join("keys", "user.coi.persistent"):   "true",
				filepath.Join("home", ".codex", "config.toml"): "x",
			})
			var lines []string
			err := Cleanup(CleanupOptions{
				ContainerName:      "coi-custom",
				SessionID:          "s1",
				SaveSession:        true,
				SessionsDir:        t.TempDir(),
				Tool:               tool.NewCodex(),
				ProfileName:        tc.profile,
				ProfileFromDefault: tc.fromDefault,
				Logger:             func(msg string) { lines = append(lines, msg) },
			})
			if err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			logs := strings.Join(lines, "\n")
			if !strings.Contains(logs, tc.want) {
				t.Errorf("missing %q in:\n%s", tc.want, logs)
			}
			if !strings.Contains(logs, "in this workspace") {
				t.Errorf("a --container launch reads the protected paths and profiles of the directory it starts in; the message must name the workspace:\n%s", logs)
			}
		})
	}
}

// Without the key the stopped ephemeral container is still removed.
func TestCleanup_RemovesStoppedEphemeralContainer(t *testing.T) {
	calls, _, teardowns, md := cleanupStoppedSession(t, "false")
	if !strings.Contains(calls, "delete ") {
		t.Errorf("stopped ephemeral container not deleted; calls:\n%s", calls)
	}
	if teardowns != 1 {
		t.Errorf("network torn down %d times; want 1", teardowns)
	}
	if md.Persistent {
		t.Error("saved metadata persistent = true; want false")
	}
}

// A mark that cannot be read could say persistent: the stopped ephemeral
// container is kept with a warning naming it, while the session save still
// runs and nothing is deleted.
func TestCleanup_KeepsContainerWhenMarkUnreadable(t *testing.T) {
	calls, logs, teardowns, md := cleanupStoppedSession(t, "ERR")
	if strings.Contains(calls, "delete ") {
		t.Errorf("container deleted on an unreadable mark; calls:\n%s", calls)
	}
	if teardowns != 0 {
		t.Errorf("network torn down %d times for a kept container", teardowns)
	}
	if !strings.Contains(logs, "cannot read the persistent mark of container coi-persisted-cleanup-1") ||
		!strings.Contains(logs, "keeping the container") {
		t.Errorf("want a warning naming the container; log:\n%s", logs)
	}
	if md.Persistent {
		t.Error("saved metadata persistent = true; want the launch mode false")
	}
}

// A persistent container kept running is stopped with coi container stop,
// not coi shutdown or coi kill: both delete it.
func TestCleanup_KeptRunningPersistentNamesContainerStop(t *testing.T) {
	name := "coi-persist-running-1"
	fakeLimitsIncusCases(t, name, "", "RUNNING", `  *" exec "*) echo `+guestStateNoSystemd+` ;;
`)
	var lines []string
	err := Cleanup(CleanupOptions{
		ContainerName: name,
		Persistent:    true,
		Logger:        func(msg string) { lines = append(lines, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	logs := strings.Join(lines, "\n")
	want := "use 'coi attach' to reconnect, 'coi container stop " + name + "' to stop, or 'coi container stop --force " + name + "' to force stop"
	if !strings.Contains(logs, want) || strings.Contains(logs, "coi shutdown") || strings.Contains(logs, "coi kill") {
		t.Errorf("want the kept running message naming coi container stop; log:\n%s", logs)
	}
}
