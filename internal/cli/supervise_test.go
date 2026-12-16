package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

func TestNeedsSupervisor(t *testing.T) {
	on, off := true, false
	cases := []struct {
		name       string
		monitoring *bool
		maxDur     string
		want       bool
	}{
		{"nothing to supervise", &off, "", false},
		{"monitoring enabled", &on, "", true},
		{"runtime limit only", &off, "15s", true},
		{"zero runtime limit", &off, "0", false},
		{"invalid runtime limit", &off, "soon", false},
	}
	for _, tc := range cases {
		cfg := &config.Config{Monitoring: config.MonitoringConfig{Enabled: tc.monitoring}}
		got := needsSupervisor(cfg, config.RuntimeLimits{MaxDuration: tc.maxDur})
		if got != tc.want {
			t.Errorf("%s: needsSupervisor = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A second supervisor for the same container must not start while the first
// holds the lock, and the lock frees up once the first lets go.
func TestLockSupervisor_IsExclusive(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "run", "c.supervisor.lock")

	first, err := lockSupervisor(lockPath)
	if err != nil || first == nil {
		t.Fatalf("first lock: got (%v, %v), want a held lock", first, err)
	}
	second, err := lockSupervisor(lockPath)
	if err != nil || second != nil {
		t.Fatalf("second lock while held: got (%v, %v), want (nil, nil)", second, err)
	}
	_ = first.Close()

	third, err := lockSupervisor(lockPath)
	if err != nil || third == nil {
		t.Fatalf("lock after release: got (%v, %v), want a held lock", third, err)
	}
	_ = third.Close()
}

// supervisorLockHeld reports a held supervisor lock, false for a free one,
// and false without creating the file when no lock exists yet.
func TestSupervisorLockHeld(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	held, err := supervisorLockHeld("c")
	if err != nil || held {
		t.Errorf("no lock file: got (%v, %v), want (false, nil)", held, err)
	}
	_, lockPath, err := supervisorPaths("c")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Errorf("the probe created the lock file: %v", err)
	}

	holder, err := lockSupervisor(lockPath)
	if err != nil || holder == nil {
		t.Fatalf("taking the lock: got (%v, %v), want a held lock", holder, err)
	}
	if held, err := supervisorLockHeld("c"); err != nil || !held {
		t.Errorf("held lock: got (%v, %v), want (true, nil)", held, err)
	}
	_ = holder.Close()

	if held, err := supervisorLockHeld("c"); err != nil || held {
		t.Errorf("released lock: got (%v, %v), want (false, nil)", held, err)
	}
	free, err := lockSupervisor(lockPath)
	if err != nil || free == nil {
		t.Errorf("the probe left the lock taken: got (%v, %v), want a held lock", free, err)
	}
	_ = free.Close()
}

// A supervisor start that finds the lock held waits out a brief hold (a
// `coi clean` probe) instead of concluding a supervisor already runs.
func TestLockSupervisorWaiting_WaitsOutABriefHold(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "run", "c.supervisor.lock")
	holder, err := lockSupervisor(lockPath)
	if err != nil || holder == nil {
		t.Fatalf("holding the lock: got (%v, %v), want a held lock", holder, err)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = holder.Close()
	}()

	f, err := lockSupervisorWaiting(lockPath)
	if err != nil || f == nil {
		t.Fatalf("waiting out a brief hold: got (%v, %v), want a held lock", f, err)
	}
	_ = f.Close()
}

// A start against a supervisor that really runs (the lock held for good)
// gives up within the retry budget: every re-attach onto a running
// supervisor pays that wait, so it must stay small.
func TestLockSupervisorWaiting_GivesUpWithinBudget(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "run", "c.supervisor.lock")
	holder, err := lockSupervisor(lockPath)
	if err != nil || holder == nil {
		t.Fatalf("holding the lock: got (%v, %v), want a held lock", holder, err)
	}
	defer holder.Close()

	start := time.Now()
	f, err := lockSupervisorWaiting(lockPath)
	elapsed := time.Since(start)
	if err != nil || f != nil {
		t.Fatalf("start against a running supervisor: got (%v, %v), want (nil, nil)", f, err)
	}
	if elapsed > 200*time.Millisecond {
		t.Errorf("gave up after %v, want within the retry budget", elapsed)
	}
}

// `coi clean` probing the lock in a loop must not block a start: the start
// waits out every probe and takes the lock.
func TestLockSupervisorWaiting_ProbingDoesNotBlockAStart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, lockPath, err := supervisorPaths("c")
	if err != nil {
		t.Fatal(err)
	}
	created, err := lockSupervisor(lockPath) // the file exists once a supervisor ran
	if err != nil || created == nil {
		t.Fatalf("creating the lock file: got (%v, %v)", created, err)
	}
	_ = created.Close()

	stop := make(chan struct{})
	probing := make(chan struct{})
	go func() {
		defer close(probing)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := supervisorLockHeld("c"); err != nil {
				return
			}
		}
	}()
	f, err := lockSupervisorWaiting(lockPath)
	close(stop)
	<-probing
	if err != nil || f == nil {
		t.Fatalf("start during continuous probing: got (%v, %v), want a held lock", f, err)
	}
	_ = f.Close()
}

// startSessionSupervisor must start the supervisor across a brief hold of
// the lock (a `coi clean` probe): mistaking the probe for a running
// supervisor would leave the session unmonitored.
func TestStartSessionSupervisor_StartsAcrossAProbeHold(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	statePath, lockPath, err := supervisorPaths("c")
	if err != nil {
		t.Fatal(err)
	}
	holder, err := lockSupervisor(lockPath)
	if err != nil || holder == nil {
		t.Fatalf("holding the lock: got (%v, %v), want a held lock", holder, err)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = holder.Close()
	}()

	already, err := startSessionSupervisor(supervisorState{ContainerName: "c"}, logger.NewDiscard())
	if err != nil || already {
		t.Fatalf("start across a brief hold: got (already=%v, err=%v), want the supervisor started", already, err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Errorf("no state file, the supervisor was not started: %v", err)
	}
}

// The state written for the supervisor carries only the sections it needs;
// tool, credential and environment settings (which can hold tokens) must not
// be part of it.
func TestSupervisorState_HasNoSecretBearingSections(t *testing.T) {
	data, err := json.Marshal(supervisorState{ContainerName: "c"})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"tool", "defaults", "credentials", "environment", "ssh", "prompts"} {
		for k := range fields {
			if strings.EqualFold(k, banned) {
				t.Errorf("supervisor state must not include %q", k)
			}
		}
	}
}

// A frozen (auto-paused) container is still supervised; only a deleted or
// stopped one ends the supervisor.
func TestContainerGoneFromStatus(t *testing.T) {
	cases := map[string]bool{
		"":          true,
		"\n":        true,
		"STOPPED\n": true,
		"RUNNING\n": false,
		"FROZEN\n":  false,
		"STARTING":  false,
	}
	for out, want := range cases {
		if got, _ := containerGoneFromStatus(out); got != want {
			t.Errorf("containerGoneFromStatus(%q) = %v, want %v", out, got, want)
		}
	}
}

func TestSupervisorNotice(t *testing.T) {
	const log = "/home/u/.coi/logs/coi-x-1.stderr.log"
	tests := []struct {
		name       string
		monitoring bool
		maxDur     string
		already    bool
		logPath    string
		want       string
	}{
		{
			"monitoring only", true, "", false, log,
			"[supervisor] Running security monitoring until the container stops (log: " + log + ")",
		},
		{
			"runtime limit only", false, "2h", false, log,
			"[supervisor] Running the 2h max_duration limit until the container stops (log: " + log + ")",
		},
		{
			"both", true, "30m", false, log,
			"[supervisor] Running security monitoring and the 30m max_duration limit until the container stops (log: " + log + ")",
		},
		{
			"re-attach to a running supervisor", true, "", true, log,
			"[supervisor] Already running for this container (security monitoring) (log: " + log + ")",
		},
		{
			"no log path", true, "", false, "",
			"[supervisor] Running security monitoring until the container stops",
		},
		{
			"unparseable limit is not claimed", true, "soon", false, "",
			"[supervisor] Running security monitoring until the container stops",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := supervisorNotice(tt.monitoring, tt.maxDur, tt.already, tt.logPath)
			if got != tt.want {
				t.Errorf("supervisorNotice() =\n  %q\nwant\n  %q", got, tt.want)
			}
			// Runtime-limit diagnostics must stay off the terminal (#372).
			if strings.Contains(got, "[limits]") || strings.Contains(got, "Runtime limit reached") {
				t.Errorf("notice uses a terminal-forbidden runtime-limit marker: %q", got)
			}
		})
	}
}
