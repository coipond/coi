package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// TestSetupCredentials_OneMkdirExec: [[credentials]] entries cost one exec
// that creates every destination dir of a host file that exists (none for
// an absent one) and fixes the owner and mode of an existing destination,
// then one push per file with the owner and mode set by the push.
func TestSetupCredentials_OneMkdirExec(t *testing.T) {
	dir := t.TempDir()
	var entries []CredentialEntry
	for _, name := range []string{"auth.json", "token"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, CredentialEntry{HostPath: p, ContainerPath: ".config/tool/" + name})
	}
	entries[1].Mode = "0600"
	entries = append(entries, CredentialEntry{HostPath: filepath.Join(dir, "missing"), ContainerPath: ".absent-dir/missing"})
	const name = "coi-test-credentials-1"
	logPath := fakeLimitsIncus(t, name, "")

	copied, err := setupCredentials(container.NewManager(name), "/home/code", entries, func(string) {})
	if err != nil || len(copied) != 2 {
		t.Fatalf("setupCredentials: copied = %+v, err = %v", copied, err)
	}

	push := fmt.Sprintf("file push --uid %[1]d --gid %[1]d --mode ", container.CodeUID)
	want := []string{
		"exec " + name,
		push + "0644 " + entries[0].HostPath + " " + name + "/home/code/.config/tool/auth.json",
		push + "0600 " + entries[1].HostPath + " " + name + "/home/code/.config/tool/token",
	}
	calls := incusCallsOf(t, logPath)
	if len(calls) != len(want) {
		t.Fatalf("incus calls = %d, want %d:\n%s", len(calls), len(want), strings.Join(calls, "\n"))
	}
	if !strings.HasPrefix(calls[0], want[0]+" ") {
		t.Errorf("call 0 = %q, want the mkdir exec", calls[0])
	}
	if strings.Contains(calls[0], ".absent-dir") {
		t.Errorf("call 0 = %q makes the dir of an absent host file", calls[0])
	}
	heal := fmt.Sprintf("if [ -e '/home/code/.config/tool/token' ]; then { chown -R %[1]d:%[1]d '/home/code/.config/tool/token' && chmod '0600' '/home/code/.config/tool/token'; } 2>/dev/null || echo 'coi:heal-failed /home/code/.config/tool/token'; fi", container.CodeUID)
	if !strings.Contains(calls[0], heal) {
		t.Errorf("call 0 = %q, want it to fix an existing destination: %q", calls[0], heal)
	}
	for i := 1; i < len(want); i++ {
		if calls[i] != want[i] {
			t.Errorf("call %d = %q, want %q", i, calls[i], want[i])
		}
	}
}

// TestSetupCredentials_NoHostFiles: entries whose host files are all absent
// cost no incus call.
func TestSetupCredentials_NoHostFiles(t *testing.T) {
	const name = "coi-test-credentials-none"
	logPath := fakeLimitsIncus(t, name, "")
	entries := []CredentialEntry{{HostPath: filepath.Join(t.TempDir(), "missing"), ContainerPath: ".x/missing"}}
	if copied, err := setupCredentials(container.NewManager(name), "/home/code", entries, func(string) {}); err != nil || len(copied) != 0 {
		t.Fatalf("setupCredentials: copied = %+v, err = %v", copied, err)
	}
	if b, _ := os.ReadFile(logPath); len(b) != 0 {
		t.Errorf("incus calls = %q, want none", b)
	}
}

// TestSetupCredentials_HealFailureWarns: an existing destination whose owner
// cannot be fixed is a warning for that file; the exec does not fail and
// every entry is still copied.
func TestSetupCredentials_HealFailureWarns(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "chown"), []byte("#!/bin/sh\ncase \"$*\" in *bad*) echo denied >&2; exit 1;; esac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	hostDir, home := t.TempDir(), t.TempDir()
	var entries []CredentialEntry
	for _, name := range []string{"good", "bad"} {
		p := filepath.Join(hostDir, name)
		if err := os.WriteFile(p, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, CredentialEntry{HostPath: p, ContainerPath: name})
	}
	if err := os.WriteFile(filepath.Join(home, "bad"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	var logs []string
	copied, err := setupCredentials(fakeShellManager{}, home, entries, func(s string) { logs = append(logs, s) })
	if err != nil || len(copied) != 2 {
		t.Fatalf("setupCredentials: copied = %+v, err = %v, want both copied", copied, err)
	}
	want := "  - Warning: Failed to set owner or mode of existing " + filepath.Join(home, "bad")
	if !strings.Contains(strings.Join(logs, "\n"), want) {
		t.Errorf("logs = %q, want %q", logs, want)
	}
	if got, _ := os.ReadFile(filepath.Join(home, "good")); string(got) != "good" {
		t.Errorf("good = %q, want it copied", got)
	}
}

// TestHealExistingCmd runs the command in a shell: an existing path gets the
// mode, a missing one succeeds untouched.
func TestHealExistingCmd(t *testing.T) {
	logPath := fakeChownOnPath(t)
	dir := t.TempDir()
	existing, missing := filepath.Join(dir, "f"), filepath.Join(dir, "missing")
	if err := os.WriteFile(existing, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := healExistingCmd(existing, "/home/code", "0600") + " && " + healExistingCmd(missing, "/home/code", "0600")
	if _, err := (fakeShellManager{}).ExecCommand(cmd, container.ExecCommandOptions{}); err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	if info, _ := os.Stat(existing); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", info.Mode().Perm())
	}
	if log, _ := os.ReadFile(logPath); string(log) != fmt.Sprintf("-R %[1]d:%[1]d %s\n", container.CodeUID, existing) {
		t.Errorf("chown calls = %q, want one chown -R of %s", log, existing)
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("missing path was created")
	}
	if got := healExistingCmd(existing, "/root", ""); got != "" {
		t.Errorf("/root home, no mode: %q, want no command", got)
	}
}

// pushRecorder records PushFileWithOwner calls and fails every
// CreateFileWithOwner.
type pushRecorder struct {
	container.ContainerManager
	pushes []string
}

func (r *pushRecorder) CreateFileWithOwner(string, string, int, int, string) error {
	return errors.New("write failed")
}

func (r *pushRecorder) PushFileWithOwner(src, dest string, uid, gid int, mode string) error {
	r.pushes = append(r.pushes, fmt.Sprintf("%s %s %d:%d %s", src, dest, uid, gid, mode))
	return nil
}

// TestPushMergedHostFile_FallsBackToHostFile: when the merged write fails,
// the host file itself is pushed, with the code user and the host file's mode.
func TestPushMergedHostFile_FallsBackToHostFile(t *testing.T) {
	host := filepath.Join(t.TempDir(), ".claude.json")
	if err := os.WriteFile(host, []byte(`{}`), 0o640); err != nil {
		t.Fatal(err)
	}
	r := &pushRecorder{}
	if err := pushMergedHostFile(r, host, "/home/code/.claude.json", "/home/code", []byte(`{"a":1}`), func(string) {}); err != nil {
		t.Fatalf("pushMergedHostFile: %v", err)
	}
	want := fmt.Sprintf("%s /home/code/.claude.json %[2]d:%[2]d 0640", host, container.CodeUID)
	if len(r.pushes) != 1 || r.pushes[0] != want {
		t.Errorf("pushes = %v, want [%s]", r.pushes, want)
	}
}
