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
		got := needsSupervisor(cfg, config.RuntimeLimits{MaxDuration: tc.maxDur}, nil)
		if got != tc.want {
			t.Errorf("%s: needsSupervisor = %v, want %v", tc.name, got, tc.want)
		}
	}
	if off := false; !needsSupervisor(&config.Config{Monitoring: config.MonitoringConfig{Enabled: &off}}, config.RuntimeLimits{}, &secretMaskState{}) {
		t.Error("secret masks: needsSupervisor = false, want true")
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
	t.Cleanup(func() { supervisorBusyHook = nil; _ = holder.Close() })
	fires := 0
	supervisorBusyHook = func() {
		fires++
		_ = holder.Close()
	}

	f, err := lockSupervisorWaiting(lockPath)
	if err != nil || f == nil {
		t.Fatalf("waiting out a brief hold: got (%v, %v), want a held lock", f, err)
	}
	if fires != 1 {
		t.Errorf("hook fired %d times, want once after the first busy attempt", fires)
	}
	_ = f.Close()
}

// A start against a supervisor that really runs (the lock held for good)
// gives up and reports "already running".
func TestLockSupervisorWaiting_GivesUpWhenSupervisorRuns(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "run", "c.supervisor.lock")
	holder, err := lockSupervisor(lockPath)
	if err != nil || holder == nil {
		t.Fatalf("holding the lock: got (%v, %v), want a held lock", holder, err)
	}
	defer holder.Close()

	f, err := lockSupervisorWaiting(lockPath)
	if err != nil || f != nil {
		t.Errorf("start against a running supervisor: got (%v, %v), want (nil, nil)", f, err)
	}
}

// Every re-attach onto a running supervisor waits the retry budget in full,
// so the budget must stay small (measured: one ~50 ms wait per re-attach).
func TestSupervisorBusyRetryStaysSmall(t *testing.T) {
	if supervisorBusyRetry > 100*time.Millisecond {
		t.Errorf("supervisorBusyRetry = %v, want small: a re-attach onto a running supervisor pays it in full", supervisorBusyRetry)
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
	t.Cleanup(func() { supervisorBusyHook = nil; _ = holder.Close() })
	supervisorBusyHook = func() { _ = holder.Close() }

	var started int
	prev := startSupervisorProcess
	t.Cleanup(func() { startSupervisorProcess = prev })
	startSupervisorProcess = func(exe, statePath, logPath string) error {
		started++
		return nil
	}

	already, err := startSessionSupervisor(supervisorState{ContainerName: "c"}, logger.NewDiscard())
	if err != nil || already {
		t.Fatalf("start across a brief hold: got (already=%v, err=%v), want the supervisor started", already, err)
	}
	if started != 1 {
		t.Errorf("supervisor process started %d times, want 1", started)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Errorf("no state file, the supervisor was not started: %v", err)
	}
}

// runSupervisor must take the lock across a brief hold (a `coi clean`
// probe): the child `coi shell` starts is the one that can meet a probe,
// and giving up there leaves the container unmonitored.
func TestRunSupervisor_SupervisesAcrossAProbeHold(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	off := false
	statePath, lockPath, err := supervisorPaths("c")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(supervisorState{
		ContainerName: "c",
		Monitoring:    config.MonitoringConfig{Enabled: &off},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	holder, err := lockSupervisor(lockPath)
	if err != nil || holder == nil {
		t.Fatalf("holding the lock: got (%v, %v), want a held lock", holder, err)
	}
	t.Cleanup(func() { supervisorBusyHook = nil; _ = holder.Close() })
	supervisorBusyHook = func() { _ = holder.Close() }
	// The fake lists the container Stopped: the supervisor ends after one poll.
	fakeIncusCases(t, "c", "", "", `  *"list "*"--columns=ns"*) echo "c,Stopped" ;;
`)

	if err := runSupervisor(statePath); err != nil {
		t.Fatal(err)
	}
	logData, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".coi", "logs", "c.stdout.log"))
	if err != nil {
		t.Fatalf("no supervisor log: %v", err)
	}
	if !strings.Contains(string(logData), "[supervisor] supervising c") {
		t.Errorf("the supervisor did not start supervising:\n%s", logData)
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
	cases := []struct {
		status string
		listed bool
		want   bool
	}{
		{"", false, true},
		{"Stopped", true, true},
		{"STOPPED", true, true},
		{"Running", true, false},
		{"Frozen", true, false},
		{"Starting", true, false},
	}
	for _, tc := range cases {
		if got, _ := containerGoneFromStatus(tc.status, tc.listed); got != tc.want {
			t.Errorf("containerGoneFromStatus(%q, %v) = %v, want %v", tc.status, tc.listed, got, tc.want)
		}
	}
}

// Incus matches the list filter as a case-insensitive regex, so a listed
// name that is not the queried one — a case variant (C1 for c1), a prefix
// (c10 for c1) or a regex match (cX1 for the unquoted c.1) — is not the
// supervised container: containerGone reports it deleted.
func TestContainerGone_ListedNameMustMatchExactly(t *testing.T) {
	tests := []struct {
		name  string
		query string
		cases string
	}{
		{"case variant", "c1", `  *"list ^c1\$ --format=csv --columns=s"*) echo Running ;;
  *"list ^c1\$ --format=csv --columns=ns"*) echo C1,Running ;;
`},
		{"prefix", "c1", `  *"list ^c1\$ --format=csv --columns=ns"*) echo c10,Running ;;
`},
		{"metacharacter", "c.1", `  *"list ^c.1\$ --format=csv --columns=s"*) echo Running ;;
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusCases(t, tt.query, "", "", tt.cases)
			gone, why, err := containerGone(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			if !gone || why != "was deleted" {
				t.Errorf("containerGone(%q) = (%v, %q), want (true, \"was deleted\") while no container has exactly that name", tt.query, gone, why)
			}
		})
	}
}

func TestSupervisorNotice(t *testing.T) {
	const log = "/home/u/.coi/logs/coi-x-1.stderr.log"
	tests := []struct {
		name       string
		monitoring bool
		maxDur     string
		masks      bool
		already    bool
		logPath    string
		want       string
	}{
		{
			"monitoring only", true, "", false, false, log,
			"[supervisor] Running security monitoring until the container stops (log: " + log + ")",
		},
		{
			"runtime limit only", false, "2h", false, false, log,
			"[supervisor] Running the 2h max_duration limit until the container stops (log: " + log + ")",
		},
		{
			"both", true, "30m", false, false, log,
			"[supervisor] Running security monitoring and the 30m max_duration limit until the container stops (log: " + log + ")",
		},
		{
			"re-attach to a running supervisor", true, "", false, true, log,
			"[supervisor] Already running for this container (security monitoring) (log: " + log + ")",
		},
		{
			"secret_paths only", false, "", true, false, log,
			"[supervisor] Running the secret_paths watch until the container stops (log: " + log + ")",
		},
		{
			"all three", true, "30m", true, false, "",
			"[supervisor] Running security monitoring, the 30m max_duration limit and the secret_paths watch until the container stops",
		},
		{
			"no log path", true, "", false, false, "",
			"[supervisor] Running security monitoring until the container stops",
		},
		{
			"unparseable limit is not claimed", true, "soon", false, false, "",
			"[supervisor] Running security monitoring until the container stops",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := supervisorNotice(tt.monitoring, tt.maxDur, tt.masks, tt.already, tt.logPath)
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
