package cli

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// restartShellState is a shell session on container c whose limits turn
// restart_on_max_duration to restart.
func restartShellState(c string, restart *bool) *shellState {
	return &shellState{
		sessionID: "sess-1",
		slotNum:   3,
		result:    &session.SetupResult{ContainerName: c},
		setupOpts: session.SetupOptions{LimitsConfig: &config.LimitsConfig{
			Runtime: config.RuntimeLimits{MaxDuration: "1h", RestartOnMaxDuration: restart},
		}},
	}
}

func TestStoppedForRestart(t *testing.T) {
	on, off := true, false
	reasonCase := func(reason string) string {
		return `  *"config get c1 user.coi.state_reason"*) echo "` + reason + `" ;;
`
	}
	for _, tc := range []struct {
		name       string
		restart    *bool
		reason     string
		background bool
		want       bool
	}{
		{"stopped at max_duration", &on, "max_duration", false, true},
		{"restart off", &off, "max_duration", false, false},
		{"restart unset", nil, "max_duration", false, false},
		{"user exit, no reason", &on, "", false, false},
		{"stopped by the user", &on, "user", false, false},
		{"background session", &on, "max_duration", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeIncusCases(t, "c1", "", "", reasonCase(tc.reason))
			old := background
			background = tc.background
			t.Cleanup(func() { background = old })

			got := stoppedForRestart(context.Background(), restartShellState("c1", tc.restart))
			if got != tc.want {
				t.Errorf("stoppedForRestart = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStoppedForRestart_CancelledContext(t *testing.T) {
	on := true
	fakeIncusCases(t, "c1", "", "", `  *"config get c1 user.coi.state_reason"*) echo max_duration ;;
`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if stoppedForRestart(ctx, restartShellState("c1", &on)) {
		t.Error("an interrupted session must not restart")
	}
}

func TestRestartArgs(t *testing.T) {
	for _, tc := range []struct {
		name string
		argv []string
		want []string
	}{
		{"bare coi", []string{"coi"}, []string{"coi", "--resume=sess-1", "--slot=3"}},
		{
			"after the caller's flags",
			[]string{"coi", "shell", "--slot", "1", "--profile", "p"},
			[]string{"coi", "shell", "--slot", "1", "--profile", "p", "--resume=sess-1", "--slot=3"},
		},
		{
			"replaces an earlier restart's flags",
			[]string{"coi", "shell", "--resume=old", "--slot=1", "--profile", "p"},
			[]string{"coi", "shell", "--profile", "p", "--resume=sess-1", "--slot=3"},
		},
		{
			"keeps --resume= after --",
			[]string{"coi", "shell", "--", "--resume=x"},
			[]string{"coi", "shell", "--resume=sess-1", "--slot=3", "--", "--resume=x"},
		},
		{
			"before --",
			[]string{"coi", "shell", "--", "x"},
			[]string{"coi", "shell", "--resume=sess-1", "--slot=3", "--", "x"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := restartArgs(tc.argv, "sess-1", 3); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("restartArgs = %q, want %q", got, tc.want)
			}
		})
	}
}

// Repeated restarts re-exec with the previous restart's argv: it must not
// grow.
func TestRestartArgs_StableOverRestarts(t *testing.T) {
	argv := []string{"coi", "shell", "--profile", "p"}
	once := restartArgs(argv, "sess-1", 3)
	twice := restartArgs(once, "sess-1", 3)
	if !reflect.DeepEqual(once, twice) {
		t.Errorf("second restart argv = %q, want %q", twice, once)
	}
}

func TestRestartShellSession_ExecsResume(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var gotArgv []string
	old := reexec
	reexec = func(_ string, argv []string, _ []string) error {
		gotArgv = argv
		return errors.New("recorded")
	}
	t.Cleanup(func() { reexec = old })

	err := restartShellSession(restartShellState("c1", nil))
	if err == nil || err.Error() != "recorded" {
		t.Fatalf("err = %v, want the reexec call", err)
	}
	want := restartArgs(os.Args, "sess-1", 3)
	if !reflect.DeepEqual(gotArgv, want) {
		t.Errorf("argv = %q, want %q", gotArgv, want)
	}
}

func TestRestartShellSession_WaitsForTheSupervisor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, lockPath, err := supervisorPaths("c1")
	if err != nil {
		t.Fatal(err)
	}
	held, err := lockSupervisor(lockPath)
	if err != nil || held == nil {
		t.Fatalf("lock: %v", err)
	}
	execed := false
	old := reexec
	reexec = func(string, []string, []string) error { execed = true; return nil }
	t.Cleanup(func() { reexec = old })

	if waitSupervisorExit("c1", 300*time.Millisecond) {
		t.Fatal("waitSupervisorExit = true while the lock is held")
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = held.Close()
	}()
	if err := restartShellSession(restartShellState("c1", nil)); err != nil {
		t.Fatal(err)
	}
	if !execed {
		t.Error("no restart once the supervisor released its lock")
	}
}

func TestRestartShellSession_SupervisorStillRunning(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, lockPath, _ := supervisorPaths("c1")
	held, err := lockSupervisor(lockPath)
	if err != nil || held == nil {
		t.Fatalf("lock: %v", err)
	}
	t.Cleanup(func() { _ = held.Close() })
	old, oldTimeout := reexec, supervisorExitTimeout
	reexec = func(string, []string, []string) error { t.Error("restarted while the supervisor runs"); return nil }
	supervisorExitTimeout = 200 * time.Millisecond
	t.Cleanup(func() { reexec, supervisorExitTimeout = old, oldTimeout })

	err = restartShellSession(restartShellState("c1", nil))
	if err == nil || !strings.Contains(err.Error(), "coi shell --resume=sess-1") {
		t.Errorf("err = %v, want the manual resume command", err)
	}
}
