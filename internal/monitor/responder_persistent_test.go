package monitor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakePersistIncus puts an `incus` on PATH that logs its calls and answers
// the persistence listing (`list ... --columns=ns,user.coi.persistent`) with
// listCmd, a shell command. Every other call exits 0.
func fakePersistIncus(t *testing.T, listCmd string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\ncase \"$*\" in\n" +
		"  *\"--columns=ns,user.coi.persistent\"*) " + listCmd + " ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// fakeListing makes fakePersistIncus answer the listing with the content of
// a file, returned so the test can change the container's state.
func fakeListing(t *testing.T, line string) (logPath, statePath string) {
	t.Helper()
	statePath = filepath.Join(t.TempDir(), "state")
	setListing(t, statePath, line)
	return fakePersistIncus(t, "cat "+statePath), statePath
}

// setListing writes the listing line fakeListing answers with.
func setListing(t *testing.T, statePath, line string) {
	t.Helper()
	if err := os.WriteFile(statePath, []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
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

// recordResponses makes r record each alerted threat's action and each
// onAction message.
func recordResponses(r *Responder) (actions, messages *[]string) {
	actions, messages = &[]string{}, &[]string{}
	r.onThreat = func(th ThreatEvent) { *actions = append(*actions, th.Action) }
	r.SetOnAction(func(_, msg string) { *messages = append(*messages, msg) })
	return actions, messages
}

// handle runs one threat through r.
func handle(t *testing.T, r *Responder, level ThreatLevel, title string) {
	t.Helper()
	if err := r.Handle(context.Background(), ThreatEvent{Level: level, Category: "process", Title: title}); err != nil {
		t.Fatalf("Handle = %v", err)
	}
}

func TestResponder_CriticalPausesPersistentContainer(t *testing.T) {
	logPath, _ := fakeListing(t, "c1,RUNNING,true")
	r := NewResponder("c1", false, true, nil, nil)
	actions, messages := recordResponses(r)

	handle(t, r, ThreatLevelCritical, "Reverse shell detected")

	if got := incusCallsMatching(t, logPath, "delete"); len(got) != 0 {
		t.Errorf("delete calls = %q, want none for a persistent container", got)
	}
	if got := incusCallsMatching(t, logPath, "pause c1"); len(got) != 1 {
		t.Errorf("pause calls = %q, want one", got)
	}
	if got := incusCallsMatching(t, logPath, "user.coi.state_reason=monitor:Reverse shell detected"); len(got) != 1 {
		t.Errorf("reason writes = %q, want the monitor reason", got)
	}
	if len(*actions) != 1 || (*actions)[0] != "paused" || r.killed {
		t.Errorf("actions = %q, killed = %v; want paused, not killed", *actions, r.killed)
	}
	if len(*messages) != 1 || !strings.Contains((*messages)[0], "not deleted because it is persistent") ||
		!strings.Contains((*messages)[0], "Reverse shell detected") {
		t.Errorf("messages = %q, want one naming the threat and why the container was kept", *messages)
	}
}

func TestResponder_CriticalOnFrozenPersistentOnlyLogs(t *testing.T) {
	logPath, _ := fakeListing(t, "c1,FROZEN,true")
	r := NewResponder("c1", true, true, nil, nil)
	actions, _ := recordResponses(r)

	handle(t, r, ThreatLevelCritical, "Reverse shell detected")

	if got := incusCallsMatching(t, logPath, "pause"); len(got) != 0 {
		t.Errorf("pause calls = %q, want none", got)
	}
	if got := incusCallsMatching(t, logPath, "delete"); len(got) != 0 {
		t.Errorf("delete calls = %q, want none", got)
	}
	if len(*actions) != 0 || r.killed {
		t.Errorf("alerted actions = %q, killed = %v; want only a log entry", *actions, r.killed)
	}
}

func TestResponder_CriticalAfterUnfreezePausesPersistentAgain(t *testing.T) {
	for _, first := range []ThreatLevel{ThreatLevelHigh, ThreatLevelCritical} {
		t.Run(string(first), func(t *testing.T) {
			logPath, statePath := fakeListing(t, "c1,RUNNING,true")
			r := NewResponder("c1", true, true, nil, nil)
			actions, _ := recordResponses(r)

			handle(t, r, first, "First threat")
			setListing(t, statePath, "c1,RUNNING,true") // after `coi unfreeze`
			handle(t, r, ThreatLevelCritical, "Second threat")

			if got := incusCallsMatching(t, logPath, "pause c1"); len(got) != 2 {
				t.Errorf("pause calls = %q, want one per threat", got)
			}
			if got := incusCallsMatching(t, logPath, "delete"); len(got) != 0 {
				t.Errorf("delete calls = %q, want none", got)
			}
			if len(*actions) != 2 || (*actions)[1] != "paused" {
				t.Errorf("actions = %q, want the second threat paused too", *actions)
			}
		})
	}
}

func TestResponder_CriticalKillsNonPersistentContainer(t *testing.T) {
	for _, tc := range []struct {
		name, listCmd string
	}{
		{"ephemeral", "echo c1,RUNNING,false"},
		{"lookup fails", "exit 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakePersistIncus(t, tc.listCmd)
			r := NewResponder("c1", true, true, nil, nil)
			actions, messages := recordResponses(r)

			handle(t, r, ThreatLevelCritical, "Reverse shell detected")

			if got := incusCallsMatching(t, logPath, "delete --force c1"); len(got) != 1 {
				t.Errorf("delete calls = %q, want one", got)
			}
			if got := incusCallsMatching(t, logPath, "pause"); len(got) != 0 {
				t.Errorf("pause calls = %q, want none", got)
			}
			if len(*actions) != 1 || (*actions)[0] != "killed" || !r.killed {
				t.Errorf("actions = %q, killed = %v; want killed", *actions, r.killed)
			}
			if len(*messages) != 1 || !strings.Contains((*messages)[0], "KILLED") {
				t.Errorf("messages = %q, want the kill notice", *messages)
			}
		})
	}
}

func TestResponder_PersistenceLookupHonorsContext(t *testing.T) {
	fakePersistIncus(t, "exec sleep 30")
	r := NewResponder("c1", true, true, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	persistent, frozen := r.persistentState(ctx)

	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("persistentState took %v, want it bounded by ctx", elapsed)
	}
	if persistent || frozen {
		t.Errorf("persistent = %v, frozen = %v; want neither on a failed lookup", persistent, frozen)
	}
}
