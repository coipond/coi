package monitor

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// persistListing is a fakePauseIncus arm that answers the persistence
// listing (`list ... --columns=ns,user.coi.persistent`) with listCmd, a shell
// command.
func persistListing(listCmd string) string {
	return `*"--columns=ns,user.coi.persistent"*) ` + listCmd + " ;;"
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
// onAction message; every notice is also appended to logPath (the fake
// incus call log) so tests can pin the notice's order against the calls.
func recordResponses(t *testing.T, r *Responder, logPath string) (actions, messages *[]string) {
	t.Helper()
	actions, messages = &[]string{}, &[]string{}
	r.onThreat = func(th ThreatEvent) { *actions = append(*actions, th.Action) }
	r.SetOnAction(func(_, msg string) {
		*messages = append(*messages, msg)
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
		if err == nil {
			fmt.Fprintln(f, "action:notice")
			f.Close()
		}
	})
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
	logPath := fakePauseIncus(t, persistListing("echo c1,RUNNING,true"))
	r := NewResponder("c1", false, true, nil, nil)
	actions, messages := recordResponses(t, r, logPath)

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
	logPath := fakePauseIncus(t, persistListing("echo c1,FROZEN,true"))
	r := NewResponder("c1", true, true, nil, nil)
	actions, _ := recordResponses(t, r, logPath)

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
			logPath := fakePauseIncus(t, persistListing("echo c1,RUNNING,true"))
			r := NewResponder("c1", true, true, nil, nil)
			actions, _ := recordResponses(t, r, logPath)

			handle(t, r, first, "First threat")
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
			logPath := fakePauseIncus(t, persistListing(tc.listCmd))
			r := NewResponder("c1", true, true, nil, nil)
			actions, messages := recordResponses(t, r, logPath)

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
	fakePauseIncus(t, persistListing("exec sleep 30"))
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

func TestResponder_CriticalProtectedDeleteReportsStoppedKept(t *testing.T) {
	// The persistence lookup fails, so the kill path runs; the protection
	// read says protected, and Incus refuses the delete after stopping it.
	logPath := fakePauseIncus(t,
		persistListing("exit 1"),
		`*"config get --expanded c1 security.protection.delete"*) echo true ;;`,
		`*"delete --force c1"*) echo "Error: Failed deleting instance c1 in project \"default\": Instance has delete protection enabled" >&2; exit 1 ;;`)
	r := NewResponder("c1", true, true, nil, nil)
	actions, messages := recordResponses(t, r, logPath)

	handle(t, r, ThreatLevelCritical, "Reverse shell detected")

	if got := incusCallsMatching(t, logPath, "delete --force c1"); len(got) != 1 {
		t.Errorf("delete calls = %q, want one", got)
	}
	if len(*actions) != 1 || (*actions)[0] != "killed" {
		t.Errorf("actions = %q, want the kill alert", *actions)
	}
	if !r.killed {
		t.Error("killed = false, want the threat marked handled: the stop landed")
	}
	if len(*messages) != 1 || !strings.Contains((*messages)[0], "STOPPED, not deleted because it is delete-protected") {
		t.Errorf("messages = %q, want only the kept notice — a kept container was never KILLED", *messages)
	}
	// The kept notice lands after the refused delete (it reports its outcome).
	b, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 || lines[len(lines)-1] != "action:notice" || !strings.Contains(lines[len(lines)-2], "delete --force c1") {
		t.Errorf("the kept notice must follow the refused delete:\n%s", b)
	}
}

func TestResponder_KilledNoticeSentBeforeTheDelete(t *testing.T) {
	logPath := fakePauseIncus(t, persistListing("echo c1,RUNNING,false"))
	r := NewResponder("c1", true, true, nil, nil)
	_, messages := recordResponses(t, r, logPath)

	handle(t, r, ThreatLevelCritical, "Reverse shell detected")

	if len(*messages) != 1 || !strings.Contains((*messages)[0], "KILLED") {
		t.Fatalf("messages = %q, want the kill notice", *messages)
	}
	b, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	noticeAt, deleteAt := -1, -1
	for i, l := range lines {
		if l == "action:notice" {
			noticeAt = i
		}
		if strings.Contains(l, "delete --force c1") && deleteAt == -1 {
			deleteAt = i
		}
	}
	if noticeAt == -1 || deleteAt == -1 || noticeAt > deleteAt {
		t.Errorf("the KILLED notice must precede the delete:\n%s", b)
	}
}

// A persistent original still reaches the kill when the persistence lookup
// races (says false) or fails; the copy must then be created with the keys
// the original carries cleared, so prune and `coi clean` can delete it.
func TestResponder_ForensicCopyClearsInheritedKeys(t *testing.T) {
	for _, tc := range []struct{ name, listCmd string }{
		{"lookup says false", "echo c1,RUNNING,false"},
		{"lookup fails", "exit 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakePauseIncus(t, persistListing(tc.listCmd))
			r := NewResponder("c1", true, true, nil, nil)
			r.SetForensicsOnKill(true)

			handle(t, r, ThreatLevelCritical, "Reverse shell detected")

			got := incusCallsMatching(t, logPath, "copy c1")
			if len(got) != 1 {
				t.Fatalf("copy calls = %q, want one", got)
			}
			for _, want := range []string{
				"-c security.protection.delete=false",
				"-c user.coi.delete_protection=false",
				"-c user.coi.persistent=false",
			} {
				if !strings.Contains(got[0], want) {
					t.Errorf("copy call %q lacks %q", got[0], want)
				}
			}
			// Only the copy call touches these keys: the original keeps its own.
			for _, sub := range []string{"config set", "config unset"} {
				if calls := incusCallsMatching(t, logPath, sub); len(calls) != 0 {
					t.Errorf("%q calls = %q, want none: the original keeps its keys", sub, calls)
				}
			}
		})
	}
}

// The protection read said protected, yet the delete still landed: the
// protection was removed mid-race, or the container is Incus-ephemeral and
// protected with `coi container protect` — Incus deletes an ephemeral
// container with force on stop, so the delete gets not-found, which is
// tolerated. Either way the container is gone: exactly one KILLED notice,
// never the kept notice.
func TestResponder_ProtectedButDeleteStillSucceedsReportsKilled(t *testing.T) {
	races := map[string]string{
		"unprotect-mid-race":    `*"delete --force c1"*) exit 0 ;;`,
		"ephemeral-auto-delete": `*"delete --force c1"*) echo "Error: Not found: Instance not found" >&2; exit 1 ;;`,
	}
	for name, deleteArm := range races {
		t.Run(name, func(t *testing.T) {
			logPath := fakePauseIncus(t,
				persistListing("exit 1"),
				`*"config get --expanded c1 security.protection.delete"*) echo true ;;`,
				deleteArm)
			r := NewResponder("c1", true, true, nil, nil)
			actions, messages := recordResponses(t, r, logPath)

			handle(t, r, ThreatLevelCritical, "Reverse shell detected")

			if len(*actions) != 1 || (*actions)[0] != "killed" {
				t.Errorf("actions = %q, want the kill alert", *actions)
			}
			if !r.killed {
				t.Error("killed = false, want the threat marked handled: the container is gone")
			}
			if len(*messages) != 1 || !strings.Contains((*messages)[0], "KILLED") {
				t.Errorf("messages = %q, want exactly one KILLED notice — the delete succeeded, the container is not kept", *messages)
			}
		})
	}
}
