package monitor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakePersistIncus puts an `incus` on PATH that logs its calls and answers
// `config get <c> user.coi.persistent` with persistent; getExit is that
// call's exit code (0 for everything else).
func fakePersistIncus(t *testing.T, persistent, getExit string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\ncase \"$*\" in\n" +
		"  *\"config get c1 user.coi.persistent\"*) echo " + persistent + "; exit " + getExit + " ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// incusCallsMatching returns the logged calls that contain sub.
func incusCallsMatching(t *testing.T, logPath, sub string) []string {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	var got []string
	for _, c := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.Contains(c, sub) {
			got = append(got, c)
		}
	}
	return got
}

// handleCritical runs one CRITICAL threat through a responder with auto-kill
// on and returns the threat's action and the onAction messages.
func handleCritical(t *testing.T, r *Responder, title string) (action string, messages []string) {
	t.Helper()
	r.onThreat = func(th ThreatEvent) { action = th.Action }
	r.SetOnAction(func(_, msg string) { messages = append(messages, msg) })
	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelCritical, Category: "process", Title: title}); err != nil {
		t.Fatalf("Handle = %v", err)
	}
	return action, messages
}

func TestResponder_CriticalPausesPersistentContainer(t *testing.T) {
	logPath := fakePersistIncus(t, "true", "0")
	r := NewResponder("c1", false, true, nil, nil)

	action, messages := handleCritical(t, r, "Reverse shell detected")

	if got := incusCallsMatching(t, logPath, "delete"); len(got) != 0 {
		t.Errorf("delete calls = %q, want none for a persistent container", got)
	}
	if got := incusCallsMatching(t, logPath, "pause c1"); len(got) != 1 {
		t.Errorf("pause calls = %q, want one", got)
	}
	if got := incusCallsMatching(t, logPath, "user.coi.state_reason=monitor:Reverse shell detected"); len(got) != 1 {
		t.Errorf("reason writes = %q, want the monitor reason", got)
	}
	if action != "paused" || r.killed || !r.paused {
		t.Errorf("action = %q, killed = %v, paused = %v; want paused, not killed", action, r.killed, r.paused)
	}
	if len(messages) != 1 || !strings.Contains(messages[0], "not deleted because it is persistent") ||
		!strings.Contains(messages[0], "Reverse shell detected") {
		t.Errorf("messages = %q, want one naming the threat and why the container was kept", messages)
	}
}

func TestResponder_CriticalOnPausedPersistentOnlyLogs(t *testing.T) {
	logPath := fakePersistIncus(t, "true", "0")
	r := NewResponder("c1", true, true, nil, nil)
	r.paused = true

	action, _ := handleCritical(t, r, "Reverse shell detected")

	if got := incusCallsMatching(t, logPath, "pause"); len(got) != 0 {
		t.Errorf("pause calls = %q, want none", got)
	}
	if got := incusCallsMatching(t, logPath, "delete"); len(got) != 0 {
		t.Errorf("delete calls = %q, want none", got)
	}
	if action != "" || r.killed {
		t.Errorf("alerted action = %q, killed = %v; want only a log entry", action, r.killed)
	}
}

func TestResponder_CriticalKillsNonPersistentContainer(t *testing.T) {
	for _, tc := range []struct {
		name, persistent, getExit string
	}{
		{"ephemeral", "false", "0"},
		{"lookup fails", "", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakePersistIncus(t, tc.persistent, tc.getExit)
			r := NewResponder("c1", true, true, nil, nil)

			action, messages := handleCritical(t, r, "Reverse shell detected")

			if got := incusCallsMatching(t, logPath, "delete --force c1"); len(got) != 1 {
				t.Errorf("delete calls = %q, want one", got)
			}
			if got := incusCallsMatching(t, logPath, "pause"); len(got) != 0 {
				t.Errorf("pause calls = %q, want none", got)
			}
			if action != "killed" || !r.killed {
				t.Errorf("action = %q, killed = %v; want killed", action, r.killed)
			}
			if len(messages) != 1 || !strings.Contains(messages[0], "KILLED") {
				t.Errorf("messages = %q, want the kill notice", messages)
			}
		})
	}
}
