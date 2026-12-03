package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// TestSetupCredentials_OneMkdirExec: [[credentials]] entries cost one exec
// that creates every destination dir, then one push per file with the owner
// and mode set by the push (no chown or chmod exec per file).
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
	for i := 1; i < len(want); i++ {
		if calls[i] != want[i] {
			t.Errorf("call %d = %q, want %q", i, calls[i], want[i])
		}
	}
}
