package monitor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakePauseIncus puts an `incus` on PATH that logs its calls and runs arms,
// `case "$*"` clauses (e.g. `*"config set "*) exit 1 ;;`); a call no arm
// matches exits 0.
func fakePauseIncus(t *testing.T, arms ...string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\ncase \"$*\" in\n" +
		strings.Join(arms, "\n") + "\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// fakeCasesIncus is fakePauseIncus with the arms as one block of `case`
// clauses.
func fakeCasesIncus(t *testing.T, cases string) (logPath string) {
	t.Helper()
	return fakePauseIncus(t, cases)
}

func TestResponder_PauseRecordsMonitorReason(t *testing.T) {
	logPath := fakePauseIncus(t)
	r := NewResponder("c1", true, false, nil, nil)

	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelHigh, Category: "network", Title: "Reverse shell detected"}); err != nil {
		t.Fatal(err)
	}

	b, _ := os.ReadFile(logPath)
	calls := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(calls) != 3 || !strings.Contains(calls[0], "list ^c1$") || !strings.HasSuffix(calls[1], "pause c1") ||
		!strings.Contains(calls[2], "config set c1 user.coi.state_reason=monitor:Reverse shell detected user.coi.state_reason_at=") {
		t.Errorf("calls = %q, want the status lookup, pause, then the monitor reason", calls)
	}
}

func TestResponder_PauseSurvivesFailedReasonWrite(t *testing.T) {
	fakePauseIncus(t, `*"config set "*) exit 1 ;;`)
	r := NewResponder("c1", true, false, nil, nil)
	var errs []error
	r.SetOnError(func(e error) { errs = append(errs, e) })
	var actions []string
	r.SetOnAction(func(action, _ string) { actions = append(actions, action) })

	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelHigh, Title: "x"}); err != nil {
		t.Fatalf("Handle = %v, want the pause to succeed", err)
	}
	if len(actions) != 1 || actions[0] != "paused" {
		t.Errorf("actions = %q; want paused", actions)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "pause reason") {
		t.Errorf("errors = %v, want one reason-write error", errs)
	}
}

// fakeFreezableIncus puts an `incus` on PATH that keeps container c1's state
// in a file: `pause` freezes it (Incus's error when frozen), `start` resumes
// it, `list` reports it. It logs every call and returns the log and a func
// that sets the state, as `coi freeze`/`coi unfreeze` would.
func fakeFreezableIncus(t *testing.T) (logPath string, setState func(string)) {
	t.Helper()
	state := filepath.Join(t.TempDir(), "state")
	setState = func(s string) {
		if err := os.WriteFile(state, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	setState("RUNNING")
	logPath = fakeCasesIncus(t, `  *"list "*) echo "c1,$(cat `+state+`)" ;;
  *"pause c1")
    if [ "$(cat `+state+`)" = FROZEN ]; then echo "Error: The instance is already frozen" >&2; exit 1; fi
    echo FROZEN > `+state+` ;;
`)
	return logPath, setState
}

// countPauses returns how many `incus pause` calls the log holds.
func countPauses(t *testing.T, logPath string) int {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	return strings.Count(string(b), "pause c1")
}

func TestResponder_UserFreezeOnlyLogsAndKeepsAutoPause(t *testing.T) {
	logPath, setState := fakeFreezableIncus(t)
	var actions []string
	r := NewResponder("c1", true, false, nil, func(t ThreatEvent) { actions = append(actions, t.Action) })
	var banners []string
	r.SetOnAction(func(action, _ string) { banners = append(banners, action) })

	// A HIGH threat while the user froze the container: logged, no pause.
	setState("FROZEN")
	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelHigh, Title: "first"}); err != nil {
		t.Fatal(err)
	}
	if n := countPauses(t, logPath); n != 0 || len(actions) != 0 || len(banners) != 0 {
		t.Fatalf("frozen container: pauses = %d, alerts = %q, banners = %q; want none", n, actions, banners)
	}

	// After `coi unfreeze`, a new HIGH threat pauses again.
	setState("RUNNING")
	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelHigh, Title: "second"}); err != nil {
		t.Fatal(err)
	}
	if n := countPauses(t, logPath); n != 1 || len(banners) != 1 || banners[0] != "paused" {
		t.Errorf("after unfreeze: pauses = %d, banners = %q; want one pause", n, banners)
	}
}

func TestResponder_PausesAgainAfterUnfreeze(t *testing.T) {
	logPath, setState := fakeFreezableIncus(t)
	r := NewResponder("c1", true, false, nil, nil)

	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelHigh, Title: "first"}); err != nil {
		t.Fatal(err)
	}
	// Frozen by that pause: a further threat is only logged.
	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelHigh, Title: "while frozen"}); err != nil {
		t.Fatal(err)
	}
	if n := countPauses(t, logPath); n != 1 {
		t.Fatalf("pauses = %d, want 1", n)
	}

	setState("RUNNING")
	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelHigh, Title: "after unfreeze"}); err != nil {
		t.Fatal(err)
	}
	if n := countPauses(t, logPath); n != 2 {
		t.Errorf("pauses = %d, want 2: auto-pause must work after coi unfreeze", n)
	}
}

func TestResponder_FailedStatusLookupStillPauses(t *testing.T) {
	logPath := fakeCasesIncus(t, "  *\"list \"*) echo \"Error: daemon unreachable\" >&2; exit 1 ;;\n")
	r := NewResponder("c1", true, false, nil, nil)

	if err := r.Handle(context.Background(), ThreatEvent{Level: ThreatLevelHigh, Title: "x"}); err != nil {
		t.Fatal(err)
	}
	if n := countPauses(t, logPath); n != 1 {
		t.Errorf("pauses = %d, want 1: a failed status lookup must not skip the pause", n)
	}
}

func TestResponder_HighStatusLookupHonorsContext(t *testing.T) {
	fakePauseIncus(t, `*"list "*|*"pause c1") exec sleep 30 ;;`)
	r := NewResponder("c1", true, false, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_ = r.Handle(ctx, ThreatEvent{Level: ThreatLevelHigh, Title: "x"})

	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("Handle took %v, want it bounded by ctx", elapsed)
	}
}
