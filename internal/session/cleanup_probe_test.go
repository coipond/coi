package session

import (
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// fakeProber scripts successive probe answers; Running and Stopped answers
// come from a function of the call index so tests can flip state mid-flight.
type fakeProber struct {
	outs      []string
	errs      []error
	execs     int
	running   func(call int) (bool, error)
	runCalls  int
	stopped   func(call int) (bool, error)
	stopCalls int
}

func (f *fakeProber) ExecCommand(_ string, _ container.ExecCommandOptions) (string, error) {
	i := f.execs
	f.execs++
	var out string
	var err error
	if i < len(f.outs) {
		out = f.outs[i]
	}
	if i < len(f.errs) {
		err = f.errs[i]
	}
	return out, err
}

func (f *fakeProber) Running() (bool, error) {
	i := f.runCalls
	f.runCalls++
	if f.running == nil {
		return true, nil
	}
	return f.running(i)
}

func (f *fakeProber) Stopped() (bool, error) {
	i := f.stopCalls
	f.stopCalls++
	if f.stopped == nil {
		return false, nil
	}
	return f.stopped(i)
}

func busDownErr() error {
	return &container.ExitError{ExitCode: 1, Stderr: "Failed to connect to bus: Host is down"}
}

func noSystemdErr() error {
	return &container.ExitError{ExitCode: 127, Stderr: "bash: line 1: systemctl: command not found"}
}

func TestGuestShutdownInProgress_Stopping(t *testing.T) {
	f := &fakeProber{outs: []string{"stopping"}}
	if !guestShutdownInProgress(f) {
		t.Error("'stopping' must classify as shutdown in progress")
	}
	if f.execs != 1 {
		t.Errorf("one probe should suffice, got %d", f.execs)
	}
}

// fastShutdown runs the detector with tiny timing so tests never sleep the real
// window, while exercising the same logic (and the same healthyConfirmChecks).
func fastShutdown(f *fakeProber) bool {
	return shutdownInProgress(f, time.Millisecond, 100*time.Millisecond, healthyConfirmChecks)
}

func TestGuestShutdownInProgress_HealthyStatesAreUserExit(t *testing.T) {
	for _, state := range []string{"running", "degraded", "maintenance", "initializing", "starting"} {
		// A healthy state must classify as a normal exit — but only after it
		// PERSISTS (healthyConfirmChecks in a row), so a close's brief pre-stopping
		// "running" can't be mistaken for it (issue #616).
		outs := make([]string, healthyConfirmChecks)
		for i := range outs {
			outs[i] = state
		}
		f := &fakeProber{outs: outs}
		if fastShutdown(f) {
			t.Errorf("%q sustained must classify as a normal exit", state)
		}
	}
}

func TestGuestShutdownInProgress_BusDownIsShutdown(t *testing.T) {
	// systemctl ran but systemd's bus is gone while the container still
	// reports Running: the shutdown tail.
	f := &fakeProber{outs: []string{""}, errs: []error{busDownErr()}}
	if !guestShutdownInProgress(f) {
		t.Error("an answered-but-bus-down probe must classify as shutdown")
	}
}

func TestGuestShutdownInProgress_NoSystemdFastExit(t *testing.T) {
	// An image that can never answer must not burn the retry budget on
	// every session exit.
	f := &fakeProber{outs: []string{""}, errs: []error{noSystemdErr()}}
	start := time.Now()
	if guestShutdownInProgress(f) {
		t.Error("missing systemctl must classify as a normal exit")
	}
	if f.execs != 1 {
		t.Errorf("no-systemd must be decided on the first probe, got %d probes", f.execs)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("no-systemd classification took %v, must not sleep", elapsed)
	}
}

func TestGuestShutdownInProgress_AmbiguousThenStopped(t *testing.T) {
	// "unknown"/"offline" (late-poweroff tail) is ambiguous; the container
	// stopping during the observation window resolves it as a shutdown.
	f := &fakeProber{
		outs:    []string{"unknown", "offline"},
		running: func(call int) (bool, error) { return call < 1, nil },
	}
	if !fastShutdown(f) {
		t.Error("ambiguous states with the container then stopping must classify as shutdown")
	}
}

func TestGuestShutdownInProgress_TransportErrorOnLiveContainer(t *testing.T) {
	// Exec yields nothing, container stays verifiably running: user exit
	// (after the bounded retries) — a broken exec must not delete containers.
	f := &fakeProber{errs: repeatErr(errors.New("x"), 200)}
	if fastShutdown(f) {
		t.Error("a persistently unanswerable probe on a running container must classify as a normal exit")
	}
}

func TestGuestShutdownInProgress_RunningErrorDoesNotCountAsStopped(t *testing.T) {
	// Incus daemon errors during the ambiguous branch must NOT be read as
	// "container stopped" (the swallowed-error chain from the review).
	f := &fakeProber{
		outs:    make([]string, 200), // all "" -> no-answer, ambiguous
		running: func(int) (bool, error) { return false, errors.New("incus daemon restarting") },
	}
	for i := range f.outs {
		f.outs[i] = "unknown"
	}
	if fastShutdown(f) {
		t.Error("a Running() error must not be treated as evidence of a shutdown")
	}
}

func TestContainerRunning_ErrorIsUnknownNotStopped(t *testing.T) {
	f := &fakeProber{running: func(int) (bool, error) { return false, errors.New("boom") }}
	if _, ok := containerRunning(f); ok {
		t.Error("persistent Running() errors must report state as unknown")
	}

	// A transient error followed by a clean answer resolves.
	f2 := &fakeProber{running: func(call int) (bool, error) {
		if call == 0 {
			return false, errors.New("blip")
		}
		return true, nil
	}}
	running, ok := containerRunning(f2)
	if !ok || !running {
		t.Errorf("expected (running=true, ok=true) after a transient blip, got (%v, %v)", running, ok)
	}
}

func TestWaitForStopped(t *testing.T) {
	// Stops on the second poll.
	f := &fakeProber{stopped: func(call int) (bool, error) { return call >= 1, nil }}
	stopped, interrupted := waitForStopped(f, 5*time.Second)
	if !stopped || interrupted {
		t.Errorf("expected (stopped=true, interrupted=false), got (%v, %v)", stopped, interrupted)
	}

	// Never stops: times out, and daemon errors are not "stopped".
	f2 := &fakeProber{stopped: func(int) (bool, error) { return true, errors.New("err") }}
	stopped, _ = waitForStopped(f2, time.Second)
	if stopped {
		t.Error("Stopped() errors must not satisfy the stopped condition")
	}
}

// A slow guest poweroff reads Running, then Stopping/Error, then Running
// again while Incus runs its stop hook, then Stopped. A "not running" answer
// mid-shutdown must not end the wait: the re-read would then see Running and
// cleanup would keep the ephemeral container.
func TestWaitForStopped_IgnoresNotRunningUntilStopped(t *testing.T) {
	f := &fakeProber{
		running: func(int) (bool, error) { return false, nil },
		stopped: func(call int) (bool, error) { return call >= 3, nil },
	}
	stopped, interrupted := waitForStopped(f, 5*time.Second)
	if !stopped || interrupted {
		t.Fatalf("expected (stopped=true, interrupted=false), got (%v, %v)", stopped, interrupted)
	}
	if f.runCalls != 0 {
		t.Errorf("waitForStopped must not trust Running(), got %d calls", f.runCalls)
	}
	if f.stopCalls != 5 {
		t.Errorf("expected to wait for the 5th answer (the 2nd Stopped in a row), got %d calls", f.stopCalls)
	}
}

// ---- issue #616: `close` (systemctl --force poweroff) mislabeled "kept running" ----

func repeatErr(err error, n int) []error {
	out := make([]error, n)
	for i := range out {
		out[i] = err
	}
	return out
}

// Repro A — the pre-"stopping" race. `close` execs `systemctl --force poweroff`,
// which ENQUEUES the poweroff and exits, ending the session before systemd flips
// its manager state to "stopping". The first probe therefore catches a healthy
// "running", and the container stops a moment later. Detection must not conclude
// "normal exit" from that single hasty probe.
func TestGuestShutdownInProgress_ClosePreStoppingRace_Regression(t *testing.T) {
	f := &fakeProber{
		outs:    []string{"running", "running", "running"},             // systemd not yet in "stopping"
		running: func(call int) (bool, error) { return call < 2, nil }, // stops shortly after
	}
	if !fastShutdown(f) {
		t.Error("issue #616: a close caught during systemd's pre-stopping window " +
			"(probe says running, container then stops) must be detected as a shutdown, not 'kept running'")
	}
}

// Repro B — the exec-goes-dark race. During `--force poweroff` the guest exec
// transport is torn down before incus marks the container stopped, so the probe
// returns no answer while Running() still reports true, and the container only
// reaches "stopped" AFTER the old fixed 3s (6x500ms) retry budget. Detection must
// observe the outside state long enough to see it stop.
func TestGuestShutdownInProgress_CloseExecGoesDark_Regression(t *testing.T) {
	const stopAfter = 10 // stops on the 11th Running() check — past the old 6-retry budget
	f := &fakeProber{
		errs:    repeatErr(errors.New("exec: connection reset by peer"), 60),
		running: func(call int) (bool, error) { return call < stopAfter, nil },
	}
	if !fastShutdown(f) {
		t.Error("issue #616: a close whose container reaches 'stopped' after the old retry budget " +
			"must still be detected — observe the outside (incus) state until it stops")
	}
}

// ---- marker-aware probe: one probe instead of a 3x500ms confirmation ----

func TestClassifyGuestProbe(t *testing.T) {
	cases := []struct {
		name, out string
		err       error
		state     string
		capable   bool
	}{
		{"healthy capable", "running\ncoi:marker-capable\n", nil, "running", true},
		{"healthy legacy image", "running\n", nil, "running", false},
		{"close marker", "running\ncoi:marker\ncoi:marker-capable\n", errors.New("exit 1"), guestStateShutdownRequested, true},
		{"queued poweroff job", "running\ncoi:queued\n", nil, guestStateShutdownRequested, false},
		{"stopping", "stopping\ncoi:marker-capable\n", nil, "stopping", true},
		{"bus down", "", busDownErr(), guestStateBusDown, false},
		{"bus down, flags only", "coi:marker-capable\n", busDownErr(), guestStateBusDown, true},
		{"no systemd", "", noSystemdErr(), guestStateNoSystemd, false},
		{"transport error", "", errors.New("connection reset"), guestStateNoAnswer, false},
	}
	for _, c := range cases {
		got := classifyGuestProbe(c.out, c.err)
		if got.state != c.state || got.markerCapable != c.capable {
			t.Errorf("%s: got %+v, want state=%q capable=%v", c.name, got, c.state, c.capable)
		}
	}
}

// On a marker-capable image a healthy answer with no marker is a plain exit:
// decided on the first probe, with no confirmation sleeps.
func TestGuestShutdownInProgress_MarkerCapableHealthyExitsFast(t *testing.T) {
	f := &fakeProber{outs: []string{"running\ncoi:marker-capable"}}
	if shutdownInProgress(f, time.Hour, time.Hour, healthyConfirmChecks) {
		t.Error("healthy, no marker, capable image: must be a normal exit")
	}
	if f.execs != 1 {
		t.Errorf("one probe should suffice on a marker-capable image, got %d", f.execs)
	}
}

// A close on a marker-capable image is caught on the first probe even while
// systemd still says "running" (the #616 pre-stopping window).
func TestGuestShutdownInProgress_MarkerDetectsCloseInPreStoppingWindow(t *testing.T) {
	f := &fakeProber{outs: []string{"running\ncoi:marker\ncoi:marker-capable"}}
	if !shutdownInProgress(f, time.Hour, time.Hour, healthyConfirmChecks) {
		t.Error("a fresh shutdown marker must classify as shutdown in progress")
	}
}

// The probe script must stay one exec and carry every signal the classifier
// expects.
func TestGuestProbeScriptSignals(t *testing.T) {
	for _, want := range []string{"systemctl is-system-running", ShutdownMarkerPath, "coi:marker", "coi:queued", "coi:marker-capable", "list-jobs"} {
		if !strings.Contains(guestProbeScript, want) {
			t.Errorf("probe script missing %q", want)
		}
	}
}

// ExecScript records the script like ExecCommand: a guest script travels on
// stdin, the tests inspect the same text.
func (f *fakeProber) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	return f.ExecCommand(script, opts)
}

// fakeIncusStatuses is a fake incus whose status reads (`incus list
// --columns=ns`) answer from a scripted sequence: the first read answers the
// existence check (`Manager.Exists`) with RUNNING and is not counted; the Nth
// counted read gets line N of the states file, and past the end the last line
// repeats. Every `incus exec` answers probe. statusReads counts the scripted
// answers served.
func fakeIncusStatuses(t *testing.T, name string, states []string, probe string) (logPath string) {
	t.Helper()
	logPath = fakeLimitsIncusCases(t, name, "", "RUNNING",
		`  *"list "*"--columns=ns"*) if [ ! -f "$d/exists" ]; then : > "$d/exists"; echo "`+name+`,RUNNING"; else n=$(( $(cat "$d/n" 2>/dev/null || echo 0) + 1 )); echo $n > "$d/n"; s=$(sed -n "${n}p" "$d/states"); [ -n "$s" ] || s=$(tail -n 1 "$d/states"); echo "`+name+`,$s"; fi ;;
  *" exec "*) echo `+probe+` ;;
`)
	if err := os.WriteFile(filepath.Join(filepath.Dir(logPath), "states"), []byte(strings.Join(states, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return logPath
}

// statusReads returns how many scripted status answers fakeIncusStatuses has
// served.
func statusReads(t *testing.T, logPath string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(logPath), "n"))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatalf("status counter unreadable: %q", b)
	}
	return n
}

func TestWaitForStopped_NeedsStoppedTwiceInARow(t *testing.T) {
	for _, c := range []struct {
		name    string
		stopped func(int) (bool, error)
		calls   int
	}{
		{
			name: "a lone Stopped does not end the wait",
			stopped: func(call int) (bool, error) {
				return []bool{false, true, false, true, true}[min(call, 4)], nil
			},
			calls: 5,
		},
		{
			name: "an error resets the streak",
			stopped: func(call int) (bool, error) {
				if call == 1 {
					return true, errors.New("incus daemon unreachable")
				}
				return true, nil
			},
			calls: 4,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeProber{stopped: c.stopped}
			stopped, interrupted := waitForStopped(f, 5*time.Second)
			if !stopped || interrupted {
				t.Errorf("expected (stopped=true, interrupted=false), got (%v, %v)", stopped, interrupted)
			}
			if f.stopCalls != c.calls {
				t.Errorf("expected the stop on the %dth answer, got %d calls", c.calls, f.stopCalls)
			}
		})
	}
}

// confirmStopped decides the stale-first-read question: two stopped answers
// confirm, a RUNNING answer ends the wait at once as stale, FROZEN decides
// as-is, and transient states or daemon errors never confirm - and never let
// an earlier stopped answer keep its streak.
func TestConfirmStopped(t *testing.T) {
	type answer struct {
		status string
		listed bool
		err    error
	}
	for _, c := range []struct {
		name      string
		answers   []answer
		want      confirmResult
		wantPolls int // 0: the timeout case, poll count not asserted
	}{
		{name: "two stopped answers confirm", answers: []answer{{"STOPPED", true, nil}, {"STOPPED", true, nil}}, want: stopConfirmed, wantPolls: 2},
		{name: "gone counts as stopped", answers: []answer{{"", false, nil}, {"", false, nil}}, want: stopConfirmed, wantPolls: 2},
		{name: "running ends at once as stale", answers: []answer{{"RUNNING", true, nil}}, want: stopStale, wantPolls: 1},
		{name: "a lone stopped then running is stale", answers: []answer{{"STOPPED", true, nil}, {"RUNNING", true, nil}}, want: stopStale, wantPolls: 2},
		{name: "frozen decides at once", answers: []answer{{"FROZEN", true, nil}}, want: stopFrozen, wantPolls: 1},
		{name: "an error resets the streak", answers: []answer{{"STOPPED", true, nil}, {"", true, errors.New("incus unreachable")}, {"STOPPED", true, nil}, {"STOPPED", true, nil}}, want: stopConfirmed, wantPolls: 4},
		{name: "a transient state resets the streak", answers: []answer{{"STOPPED", true, nil}, {"ERROR", true, nil}, {"STOPPED", true, nil}, {"STOPPED", true, nil}}, want: stopConfirmed, wantPolls: 4},
		{name: "transient states never confirm", answers: []answer{{"STOPPING", true, nil}, {"ERROR", true, nil}}, want: stopAmbiguous},
	} {
		t.Run(c.name, func(t *testing.T) {
			polls := 0
			poll := func() (string, bool, error) {
				a := c.answers[min(polls, len(c.answers)-1)]
				polls++
				return a.status, a.listed, a.err
			}
			timeout := 600 * time.Millisecond
			if c.wantPolls == 0 {
				timeout = 1100 * time.Millisecond
			} else if c.wantPolls > 1 {
				timeout = time.Duration(c.wantPolls) * 600 * time.Millisecond
			}
			if got := confirmStopped(poll, timeout); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
			if c.wantPolls != 0 && polls != c.wantPolls {
				t.Errorf("polls = %d, want %d", polls, c.wantPolls)
			}
		})
	}
}

// Ctrl+C (SIGINT) during the confirmation wait must end it at once rather
// than burn the whole window: an interrupted wait is no confirmation, so
// the caller fails safe and leaves the container untouched.
func TestConfirmStopped_InterruptEndsWait(t *testing.T) {
	// Keep the test process alive on SIGINT: with a channel registered, Go
	// delivers the signal to channels instead of terminating.
	keep := make(chan os.Signal, 1)
	signal.Notify(keep, os.Interrupt)
	defer signal.Stop(keep)

	resc := make(chan confirmResult, 1)
	go func() {
		poll := func() (string, bool, error) { return "ERROR", true, nil }
		resc <- confirmStopped(poll, 10*time.Second)
	}()
	time.Sleep(200 * time.Millisecond) // let it start polling
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-resc:
		if got != stopAmbiguous {
			t.Errorf("got %v, want ambiguous", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SIGINT must end the confirmation wait")
	}
}

// TestCleanup_ShutdownWaitsOutStopHookRunning: after a guest poweroff Incus
// can list the container STOPPED (or STOPPING/ERROR) while its stop hook
// still runs, then RUNNING again, then the real STOPPED. Cleanup must act on
// the final state: never "Container kept running", an ephemeral container
// removed, a persistent one kept stopped.
func TestCleanup_ShutdownWaitsOutStopHookRunning(t *testing.T) {
	ciStates := []string{"RUNNING", "RUNNING", "STOPPED", "RUNNING", "STOPPED"}
	stoppingStates := []string{"RUNNING", "RUNNING", "STOPPING", "ERROR", "STOPPED", "RUNNING", "STOPPED"}

	for _, c := range []struct {
		name       string
		persistent bool
		keepSave   bool
		states     []string
		probe      string
		wantLog    string
		wantCalls  string
		wantAbsent []string
		reads      int
	}{
		{
			name:       "ephemeral",
			states:     ciStates,
			probe:      "stopping",
			wantLog:    "Container was stopped, removing...",
			wantCalls:  "delete coi-stop-hook-ephemeral --force",
			wantAbsent: []string{"Container kept running"},
			reads:      7,
		},
		{
			name:       "persistent",
			persistent: true,
			states:     ciStates,
			probe:      "stopping",
			wantLog:    "Container kept (stopped)",
			wantAbsent: []string{"Container kept running", "delete coi-stop-hook-persistent", "stop coi-stop-hook-persistent"},
			reads:      8,
		},
		{
			name:       "keep_on_failed_save",
			keepSave:   true,
			states:     ciStates,
			probe:      "stopping",
			wantLog:    "Container kept (stopped) - session data could NOT be saved",
			wantAbsent: []string{"Container kept running", "delete coi-stop-hook-keep-on-failed-save"},
			reads:      8,
		},
		{
			name:       "stopping_and_error_tail",
			states:     stoppingStates,
			probe:      "stopping",
			wantLog:    "Container was stopped, removing...",
			wantCalls:  "delete coi-stop-hook-stopping-and-error-tail --force",
			wantAbsent: []string{"Container kept running"},
			reads:      9,
		},
		{
			name:       "real_kept_running",
			states:     []string{"RUNNING"},
			probe:      guestStateNoSystemd,
			wantLog:    "Container kept running",
			wantAbsent: []string{"delete coi-stop-hook-real-kept-running"},
			reads:      2,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			name := "coi-stop-hook-" + strings.ReplaceAll(c.name, "_", "-")
			logPath := fakeIncusStatuses(t, name, c.states, c.probe)
			var lines []string
			opts := CleanupOptions{
				ContainerName: name,
				Persistent:    c.persistent,
				Logger:        func(msg string) { lines = append(lines, msg) },
			}
			if c.keepSave {
				opts.SessionID = "s1"
				opts.SaveSession = true
				opts.KeepOnFailedSave = true
				opts.Tool = tool.NewCodex()
				opts.NetworkManager = &fakeNetworkManager{}
				sessionsDir := filepath.Join(t.TempDir(), "sessions-codex")
				if err := os.WriteFile(sessionsDir, nil, 0o644); err != nil {
					t.Fatal(err)
				}
				opts.SessionsDir = sessionsDir
			}
			if err := Cleanup(opts); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			logs := strings.Join(lines, "\n")
			if !strings.Contains(logs, c.wantLog) {
				t.Errorf("missing %q in cleanup log:\n%s", c.wantLog, logs)
			}
			b, _ := os.ReadFile(logPath)
			calls := string(b)
			if c.wantCalls != "" && !strings.Contains(calls, c.wantCalls) {
				t.Errorf("incus calls missing %q:\n%s", c.wantCalls, calls)
			}
			for _, s := range c.wantAbsent {
				if strings.Contains(logs, s) || strings.Contains(calls, s) {
					t.Errorf("%q must not appear; log:\n%s\ncalls:\n%s", s, logs, calls)
				}
			}
			if got := statusReads(t, logPath); got != c.reads {
				t.Errorf("status reads = %d, want %d\ncalls:\n%s", got, c.reads, calls)
			}
		})
	}
}

// The first status answer is a stale STOPPED, ERROR or STOPPING; the
// container then confirms its stop, once after a further RUNNING answer
// and once directly.
func TestCleanup_NotRunningWaitsForConfirmedStop(t *testing.T) {
	for _, first := range []string{"STOPPED", "ERROR", "STOPPING"} {
		t.Run(first, func(t *testing.T) {
			name := "coi-confirm-stop-" + strings.ToLower(first)
			logPath := fakeIncusStatuses(t, name, []string{first, "RUNNING", "STOPPED"}, "stopping")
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
			if !strings.Contains(logs, "Container kept (stopped)") {
				t.Errorf("want the kept (stopped) message; log:\n%s", logs)
			}
			if got := statusReads(t, logPath); got != 7 {
				b, _ := os.ReadFile(logPath)
				t.Errorf("status reads = %d, want 7 (the kept-report's gone re-check reads once more)\ncalls:\n%s", got, b)
			}
		})
	}
	t.Run("STOPPED without a RUNNING tail", func(t *testing.T) {
		name := "coi-confirm-stop-plain"
		logPath := fakeIncusStatuses(t, name, []string{"STOPPED"}, "stopping")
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
		if !strings.Contains(logs, "Container kept (stopped)") {
			t.Errorf("want the kept (stopped) message; log:\n%s", logs)
		}
		if got := statusReads(t, logPath); got != 4 {
			t.Errorf("status reads = %d, want 4 (the kept-report's gone re-check reads once more): the stop must be confirmed even without a RUNNING tail", got)
		}
	})
}

// A frozen container must not pay the confirmation wait: cleanup decides at
// once, without stopping or deleting, and reports it as frozen, not stopped.
// The seam bounds the test if that skip regresses.
func TestCleanup_FrozenNotStoppedByStopConfirm(t *testing.T) {
	prev := stopConfirmTimeout
	t.Cleanup(func() { stopConfirmTimeout = prev })
	stopConfirmTimeout = time.Second
	name := "coi-confirm-frozen-1"
	logPath := fakeIncusStatuses(t, name, []string{"FROZEN"}, "stopping")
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
	if !strings.Contains(logs, "Container kept (frozen) - run 'coi unfreeze "+name+"' to resume it") {
		t.Errorf("want the kept (frozen) message; log:\n%s", logs)
	}
	if strings.Contains(logs, "kept (stopped)") {
		t.Errorf("a frozen container must not be reported as stopped; log:\n%s", logs)
	}
	if got := statusReads(t, logPath); got != 2 {
		t.Errorf("status reads = %d, want 2: a frozen container must not be polled", got)
	}
	b, _ := os.ReadFile(logPath)
	calls := string(b)
	if strings.Contains(calls, "stop "+name) || strings.Contains(calls, "delete "+name) {
		t.Errorf("the confirmation wait stopped or deleted the container:\n%s", calls)
	}
}

// A container that is frozen only while a mask is set again keeps running: a
// session that ends meanwhile must not delete it.
func TestCleanup_WaitsOutAMomentaryFreeze(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	name := "coi-momentary-freeze-1"
	logPath := fakeIncusStatuses(t, name, []string{"FROZEN"}, "running")
	release := container.LockFreeze(t.Context(), name)
	done := make(chan error, 1)
	go func() { done <- Cleanup(CleanupOptions{ContainerName: name, Logger: func(string) {}}) }()
	time.Sleep(200 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(filepath.Dir(logPath), "states"), []byte("RUNNING\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "delete ") {
		t.Errorf("a running container was deleted:\n%s", b)
	}
	container.LockFreeze(t.Context(), name)() // released again
}

// An ephemeral frozen container is handled like a stopped one - removed, or
// kept when the save failed and keep_on_failed_save is set - but the message
// must name the real state: frozen, not stopped. The delete itself needs no
// extra unfreeze or stop: delete --force force-stops a frozen container
// (SIGKILL, then unfreeze) before removing it.
func TestCleanup_FrozenEphemeralNamesFrozenState(t *testing.T) {
	prev := stopConfirmTimeout
	t.Cleanup(func() { stopConfirmTimeout = prev })
	stopConfirmTimeout = time.Second

	for _, c := range []struct {
		name       string
		keepSave   bool
		wantLog    string
		wantAbsent string
	}{
		{name: "removed", wantLog: "Container was frozen, removing...", wantAbsent: "was stopped"},
		{
			name: "kept-on-failed-save", keepSave: true,
			wantLog: "Container kept (frozen) - session data could NOT be saved", wantAbsent: "kept (stopped)",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			name := "coi-frozen-ephemeral-" + c.name
			logPath := fakeIncusStatuses(t, name, []string{"FROZEN"}, "stopping")
			var lines []string
			opts := CleanupOptions{
				ContainerName: name,
				Logger:        func(msg string) { lines = append(lines, msg) },
			}
			if c.keepSave {
				opts.SessionID = "s1"
				opts.SaveSession = true
				opts.KeepOnFailedSave = true
				opts.Tool = tool.NewCodex()
				opts.NetworkManager = &fakeNetworkManager{}
				sessionsDir := filepath.Join(t.TempDir(), "sessions-codex")
				if err := os.WriteFile(sessionsDir, nil, 0o644); err != nil {
					t.Fatal(err)
				}
				opts.SessionsDir = sessionsDir
			}
			if err := Cleanup(opts); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			logs := strings.Join(lines, "\n")
			if !strings.Contains(logs, c.wantLog) {
				t.Errorf("missing %q in cleanup log:\n%s", c.wantLog, logs)
			}
			if strings.Contains(logs, c.wantAbsent) {
				t.Errorf("%q must not appear; log:\n%s", c.wantAbsent, logs)
			}
			if got := statusReads(t, logPath); got != 2 {
				t.Errorf("status reads = %d, want 2: a frozen container must not be polled", got)
			}
			b, _ := os.ReadFile(logPath)
			calls := string(b)
			if strings.Contains(calls, "stop "+name) {
				t.Errorf("cleanup must not stop a frozen container itself; delete --force does:\n%s", calls)
			}
			if c.keepSave {
				if strings.Contains(calls, "delete "+name) {
					t.Errorf("the kept container was deleted:\n%s", calls)
				}
			} else if !strings.Contains(calls, "delete "+name+" --force") {
				t.Errorf("the ephemeral frozen container must be deleted with delete --force:\n%s", calls)
			}
		})
	}
}

// A not-running first read that Incus immediately contradicts means it was
// stale: a liblxc monitor timeout answers Stopped or Error even for a live
// container. Cleanup must end the confirmation at once and treat the
// container as running - never force-delete an ephemeral one, never claim
// "kept (stopped)" over a live one. The probe answers no-systemd: a healthy
// guest that is not shutting down, i.e. a normal exit.
func TestCleanup_UnconfirmedStopIsTreatedAsRunning(t *testing.T) {
	prev := stopConfirmTimeout
	t.Cleanup(func() { stopConfirmTimeout = prev })
	stopConfirmTimeout = 600 * time.Millisecond

	for _, c := range []struct {
		name       string
		persistent bool
		first      string
	}{
		{name: "stale stopped", persistent: true, first: "STOPPED"},
		{name: "error on live container", persistent: false, first: "ERROR"},
	} {
		t.Run(c.name, func(t *testing.T) {
			name := "coi-unconfirmed-" + strings.ReplaceAll(c.name, " ", "-")
			// RUNNING repeats past the end of the script: the container
			// is alive.
			logPath := fakeIncusStatuses(t, name, []string{c.first, "RUNNING"}, guestStateNoSystemd)
			var lines []string
			err := Cleanup(CleanupOptions{
				ContainerName: name,
				Persistent:    c.persistent,
				Logger:        func(msg string) { lines = append(lines, msg) },
			})
			if err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			logs := strings.Join(lines, "\n")
			if !strings.Contains(logs, "Container kept running") {
				t.Errorf("an unconfirmed stop must be handled as running; log:\n%s", logs)
			}
			callsB, _ := os.ReadFile(logPath)
			calls := string(callsB)
			for _, s := range []string{"kept (stopped)", "was stopped"} {
				if strings.Contains(logs, s) {
					t.Errorf("%q must not appear; log:\n%s", s, logs)
				}
			}
			for _, s := range []string{"delete " + name, "stop " + name} {
				if strings.Contains(calls, s) {
					t.Errorf("incus must not have been called with %q:\n%s", s, calls)
				}
			}
			// first read + the contradicting RUNNING answer + the probe's
			// state check: the RUNNING answer must end the confirmation at
			// once, not after polling the whole window.
			if got := statusReads(t, logPath); got != 3 {
				t.Errorf("status reads = %d, want 3\ncalls:\n%s", got, calls)
			}
		})
	}
}

// A container Incus keeps listing in a transient state (Error, Stopping)
// never confirms its stop and never contradicts it with Running. Cleanup
// must fail safe like an unreadable state: warn, touch nothing. Routing it
// into the running path would let the shutdown check read the same Error
// answer as an observed stop and force-stop a container the user wanted
// kept; routing it into the stopped path would delete an ephemeral one.
// The probe answers running: the guest is healthy, so nothing here is
// positively a shutdown.
func TestCleanup_AmbiguousStopIsLeftUntouched(t *testing.T) {
	prev := stopConfirmTimeout
	t.Cleanup(func() { stopConfirmTimeout = prev })
	stopConfirmTimeout = 600 * time.Millisecond

	for _, c := range []struct {
		name       string
		persistent bool
		state      string
	}{
		{name: "persistent error", persistent: true, state: "ERROR"},
		{name: "ephemeral error", persistent: false, state: "ERROR"},
		{name: "ephemeral stopping", persistent: false, state: "STOPPING"},
	} {
		t.Run(c.name, func(t *testing.T) {
			name := "coi-ambiguous-" + strings.ReplaceAll(c.name, " ", "-")
			logPath := fakeIncusStatuses(t, name, []string{c.state}, "running")
			var lines []string
			err := Cleanup(CleanupOptions{
				ContainerName: name,
				Persistent:    c.persistent,
				// Bounded so a regression into the shutdown path fails
				// fast instead of burning the default graceful window.
				ShutdownTimeout: 1,
				Logger:          func(msg string) { lines = append(lines, msg) },
			})
			if err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			logs := strings.Join(lines, "\n")
			if !strings.Contains(logs, "could not confirm the container stopped") {
				t.Errorf("the unconfirmed stop must be reported; log:\n%s", logs)
			}
			for _, s := range []string{"kept (stopped)", "was stopped", "shutting down", "forcing the stop"} {
				if strings.Contains(logs, s) {
					t.Errorf("%q must not appear; log:\n%s", s, logs)
				}
			}
			callsB, _ := os.ReadFile(logPath)
			calls := string(callsB)
			for _, s := range []string{"delete " + name, "stop " + name} {
				if strings.Contains(calls, s) {
					t.Errorf("incus must not have been called with %q:\n%s", s, calls)
				}
			}
			if got := statusReads(t, logPath); got < 2 {
				t.Errorf("status reads = %d, want >= 2: the confirmation must poll at least once", got)
			}
		})
	}
}

// The slow-poweroff counterpart: the first read is a stale STOPPED and the
// next answers are RUNNING - the confirmation ends at once as stale, but the
// guest really is shutting down. Falling into the running path must detect
// the shutdown and wait it out, ending in the normal stopped handling, not
// "kept running".
func TestCleanup_SlowPoweroffRecoveredAfterUnconfirmedStop(t *testing.T) {
	prev := stopConfirmTimeout
	t.Cleanup(func() { stopConfirmTimeout = prev })
	stopConfirmTimeout = 600 * time.Millisecond

	name := "coi-slow-poweroff"
	logPath := fakeIncusStatuses(t, name, []string{"STOPPED", "RUNNING", "RUNNING", "RUNNING", "RUNNING", "STOPPED", "STOPPED"}, "stopping")
	var lines []string
	err := Cleanup(CleanupOptions{
		ContainerName: name,
		Logger:        func(msg string) { lines = append(lines, msg) },
	})
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	logs := strings.Join(lines, "\n")
	if !strings.Contains(logs, "Container is shutting down, waiting for it to stop...") {
		t.Errorf("the unconfirmed stop must fall into the shutdown check; log:\n%s", logs)
	}
	if !strings.Contains(logs, "Container was stopped, removing...") {
		t.Errorf("the poweroff must still be completed as a stop-and-remove; log:\n%s", logs)
	}
	if strings.Contains(logs, "Container kept running") {
		t.Errorf("a powering-off container must never be reported as kept running; log:\n%s", logs)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "delete "+name+" --force") {
		t.Errorf("the ephemeral container must be deleted after the confirmed stop:\n%s", b)
	}
}

// Incus can list a running container as stopped once. A short freeze on the
// next read does not confirm that stop.
func TestCleanup_MomentaryFreezeDuringTheStopConfirmation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	name := "coi-momentary-freeze-3"
	logPath := fakeIncusStatuses(t, name, []string{"STOPPED", "FROZEN", "RUNNING"}, "running")
	container.LockFreeze(t.Context(), name)() // leaves the lock file
	if err := Cleanup(CleanupOptions{ContainerName: name, Logger: func(string) {}}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "delete ") {
		t.Errorf("a running container was deleted:\n%s", b)
	}
}

// A short freeze that falls on the shutdown probe is not a shutdown.
func TestCleanup_MomentaryFreezeIsNoShutdown(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	name := "coi-momentary-freeze-2"
	logPath := fakeIncusStatuses(t, name, []string{"RUNNING", "FROZEN", "RUNNING"}, "running")
	container.LockFreeze(t.Context(), name)() // the freezes of a container with masks leave the lock file
	if err := Cleanup(CleanupOptions{ContainerName: name, ShutdownTimeout: 1, Logger: func(string) {}}); err != nil {
		t.Fatal(err)
	}
	if got := statusReads(t, logPath); got < 3 {
		t.Fatalf("status reads = %d, the freeze was not reached", got)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "stop ") || strings.Contains(string(b), "delete ") {
		t.Errorf("a running container was stopped or deleted:\n%s", b)
	}
}
