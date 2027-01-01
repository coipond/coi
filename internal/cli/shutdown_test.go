package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
)

func TestShutdown_RejectsUsageErrorsBeforeIncus(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"slot flag", []string{"shutdown", "--slot", "2", "myproj"}, "coi shutdown does not take --slot"},
		{"slot flag via close", []string{"close", "--slot", "2", "myproj"}, "coi shutdown does not take --slot"},
		{"names with --all", []string{"shutdown", "--all", "--force", "coi-abc12345-1"}, "--all shuts down every container"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeDeleteIncus(t, "", "coi-abc12345-1")

			err := executeWithProfiles(t, nil, noSudoConfig, tt.args...)
			var ece *ExitCodeError
			if !errors.As(err, &ece) || ece.Code != ExitUsage {
				t.Fatalf("coi %v = %v, want an ExitCodeError with code %d", tt.args, err, ExitUsage)
			}
			if !strings.Contains(ece.Message, tt.want) {
				t.Errorf("message = %q, want it to contain %q", ece.Message, tt.want)
			}
			if b, _ := os.ReadFile(logPath); len(b) > 0 {
				t.Errorf("incus called before the usage error:\n%s", b)
			}
		})
	}
}

func TestShutdown_MissingNamedTargetFailsAfterShuttingDownTheRest(t *testing.T) {
	logPath := fakeDeleteIncus(t, "")

	err := executeWithProfiles(t, nil, noSudoConfig, "shutdown", "--force", "coi-abc12345-1", "coi-abc12345-9")
	if err == nil || ExitCodeFor(err) != ExitGeneric {
		t.Fatalf("err = %v, want a failure with exit code %d", err, ExitGeneric)
	}
	if want := "failed to shut down 1 of 2 container(s): coi-abc12345-9"; err.Error() != want {
		t.Errorf("err = %q, want %q", err, want)
	}
	if calls := deleteCalls(t, logPath); len(calls) != 1 || !strings.Contains(calls[0], "coi-abc12345-1") {
		t.Errorf("delete calls = %q, want one for coi-abc12345-1", calls)
	}
}

func TestShutdown_AllToleratesContainerGoneSinceList(t *testing.T) {
	logPath := fakeDeleteIncus(t, "", "coi-abc12345-1", "coi-abc12345-9")

	if err := executeWithProfiles(t, nil, noSudoConfig, "shutdown", "--all", "--force"); err != nil {
		t.Fatalf("coi shutdown --all --force = %v, want nil", err)
	}
	if calls := deleteCalls(t, logPath); len(calls) != 1 || !strings.Contains(calls[0], "coi-abc12345-1") {
		t.Errorf("delete calls = %q, want one for coi-abc12345-1", calls)
	}
}

func TestShutdown_DeleteFailsOnAlreadyRemovedContainerSucceeds(t *testing.T) {
	fakeDeleteIncus(t, `  *"delete "*) exit 1 ;;`)

	if err := executeWithProfiles(t, nil, noSudoConfig, "shutdown", "--force", "coi-abc12345-1"); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestShutdown_TargetNotShutDownFails(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		args  []string
		want  string
	}{
		{
			"delete fails and the container stays",
			`  *"delete "*) exit 1 ;;
  *"--columns=ns") echo coi-abc12345-1,Running ;;`,
			[]string{"shutdown", "--force", "coi-abc12345-1"},
			"failed to shut down 1 of 1 container(s): coi-abc12345-1",
		},
		{
			"state check fails",
			`  *"--columns=ns4") exit 1 ;;`,
			[]string{"shutdown", "--force", "coi-abc12345-1"},
			"failed to shut down 1 of 1 container(s): coi-abc12345-1",
		},
		{
			"--all and every listed container is gone",
			"",
			[]string{"shutdown", "--all", "--force"},
			"failed to shut down 1 of 1 container(s): coi-abc12345-9",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeDeleteIncus(t, tt.cases, "coi-abc12345-9")

			err := executeWithProfiles(t, nil, noSudoConfig, tt.args...)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("coi %v = %v, want %q", tt.args, err, tt.want)
			}
		})
	}
}

func TestShutdown_DuplicateTargetShutDownOnce(t *testing.T) {
	logPath := fakeDeleteIncus(t, "")

	if err := executeWithProfiles(t, nil, noSudoConfig, "shutdown", "--force", "coi-abc12345-1", "coi-abc12345-1"); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if calls := deleteCalls(t, logPath); len(calls) != 1 {
		t.Errorf("delete calls = %q, want one", calls)
	}
}

func TestShutdown_ProtectedStoppedKept(t *testing.T) {
	logPath := fakeDeleteIncus(t, `  *"config get --expanded coi-abc12345-1 security.protection.delete"*) echo true ;;
`, "coi-abc12345-1")
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, nil, noSudoConfig, "shutdown", "--force", "coi-abc12345-1"); err != nil {
			t.Errorf("coi shutdown --force = %v, want nil: the stop is the shutdown", err)
		}
	})
	if calls := deleteCalls(t, logPath); len(calls) != 0 {
		t.Errorf("delete calls = %q, want none", calls)
	}
	if !strings.Contains(out, "stopped, kept (delete-protected)") {
		t.Errorf("output lacks the kept line:\n%s", out)
	}
}

func TestShutdown_FrozenProtectedIsStoppedAndKept(t *testing.T) {
	logPath := fakeDeleteIncus(t, protectionGet+frozenCSV, "coi-abc12345-1")
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, nil, noSudoConfig, "shutdown", "--force", "coi-abc12345-1"); err != nil {
			t.Errorf("coi shutdown --force = %v, want nil: stopping a frozen container is the shutdown", err)
		}
	})
	if got := callsMatching(t, logPath, "stop coi-abc12345-1 --force"); len(got) != 1 {
		t.Errorf("stop calls = %q, want one: a frozen container must be stopped too", got)
	}
	if calls := deleteCalls(t, logPath); len(calls) != 0 {
		t.Errorf("delete calls = %q, want none", calls)
	}
	if !strings.Contains(out, "stopped, kept (delete-protected)") || !strings.Contains(out, "Shutdown 1 container(s)") {
		t.Errorf("output lacks the kept line and the count:\n%s", out)
	}
}

// "stopped, kept" must only print after a stop that succeeded: a failed stop
// leaves a running protected container, which is a failed shutdown.
func TestShutdown_ProtectedStopFailureIsNotShutdown(t *testing.T) {
	fakeDeleteIncus(t, protectionGet+frozenCSV+`  *"stop coi-abc12345-1 --force"*) exit 1 ;;
`, "coi-abc12345-1")
	var err error
	errMsg := captureOutput(t, &os.Stderr, func() {
		err = executeWithProfiles(t, nil, noSudoConfig, "shutdown", "--force", "coi-abc12345-1")
	})
	if err == nil || ExitCodeFor(err) != ExitGeneric {
		t.Fatalf("err = %v, want a failure with exit code %d", err, ExitGeneric)
	}
	if !strings.Contains(err.Error(), "coi-abc12345-1") {
		t.Errorf("err = %q, want it to name the container", err)
	}
	if !strings.Contains(errMsg, "delete-protected and was not stopped") {
		t.Errorf("stderr lacks the not-stopped warning:\n%s", errMsg)
	}
}

// The graceful stop failing must also count: a protected container whose
// graceful stop failed is still running, so it is not "stopped, kept".
func TestShutdown_ProtectedGracefulStopFailureIsNotShutdown(t *testing.T) {
	fakeDeleteIncus(t, protectionGet+`  *"stop coi-abc12345-1"*) exit 1 ;;
`, "coi-abc12345-1")
	var err error
	errMsg := captureOutput(t, &os.Stderr, func() {
		err = executeWithProfiles(t, nil, noSudoConfig, "shutdown", "--force", "coi-abc12345-1")
	})
	if err == nil || ExitCodeFor(err) != ExitGeneric {
		t.Fatalf("err = %v, want a failure with exit code %d", err, ExitGeneric)
	}
	if !strings.Contains(err.Error(), "coi-abc12345-1") {
		t.Errorf("err = %q, want it to name the container", err)
	}
	if !strings.Contains(errMsg, "delete-protected and was not stopped") {
		t.Errorf("stderr lacks the not-stopped warning:\n%s", errMsg)
	}
}

// A container that is frozen only while a mask is set again gets the graceful
// stop, not the forced one of a frozen container.
func TestShutdown_WaitsOutAMomentaryFreeze(t *testing.T) {
	const name = "coi-abc12345-1"
	frozen := filepath.Join(t.TempDir(), "frozen")
	logPath := fakeDeleteIncus(t, `  *"--columns=ns4"*) if [ -f `+frozen+` ]; then echo "`+name+`,FROZEN,"; else echo "`+name+`,RUNNING,"; fi ;;`, name)
	setupProfilesHome(t, nil, noSudoConfig)
	if err := os.WriteFile(frozen, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	release := container.LockFreeze(t.Context(), name)
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = os.Remove(frozen)
		release()
	}()
	if err := executeArgs(t, "shutdown", "--force", name); err != nil {
		t.Fatal(err)
	}
	if got := callsMatching(t, logPath, "stop "+name); len(got) != 1 || strings.Contains(got[0], "--force") {
		t.Errorf("stop calls = %q, want one graceful stop", got)
	}
	wantFreezeLockFree(t, name)
}

// A graceful stop that hangs until the timeout is followed by a forced one
// only when the container still runs. The status read for that must not wait
// for the freeze lock, which the command itself holds.
func TestShutdown_Timeout(t *testing.T) {
	const name = "coi-abc12345-90"
	for status, want := range map[string]struct { // the status at the timeout
		forced bool
		output string
	}{
		"RUNNING": {true, "Timeout reached, force-killing"},
		"STOPPED": {false, "Container stopped during timeout"},
		"FROZEN":  {false, "Container stopped during timeout"},
	} {
		t.Run(status, func(t *testing.T) {
			setupProfilesHome(t, nil, noSudoConfig+"[container]\nshutdown_timeout = 1\n")
			stopping := filepath.Join(t.TempDir(), "stopping")
			logPath := fakeIncusCases(t, name, "config:\n  security.protection.delete: \"true\"\ndevices: {}\n", "RUNNING", `  *" stop "*--force*) ;;
  *" stop "*) : > `+stopping+`; exec sleep 5 ;;
  *"list "*"--columns=ns"*) [ -f `+stopping+` ] && echo "`+name+`,`+status+`" || echo "`+name+`,RUNNING" ;;
`)
			start := time.Now()
			out := captureOutput(t, &os.Stdout, func() {
				if err := executeArgs(t, "shutdown", "--force", name); err != nil {
					t.Error(err)
				}
			})
			if took := time.Since(start); took > 30*time.Second {
				t.Errorf("took %s: waited for its own lock", took)
			}
			b, _ := os.ReadFile(logPath)
			if forced := strings.Contains(string(b), "stop "+name+" --force"); forced != want.forced {
				t.Errorf("forced stop = %v, want %v; calls:\n%s", forced, want.forced, b)
			}
			if !strings.Contains(out, want.output) {
				t.Errorf("output = %q, want %q", out, want.output)
			}
		})
	}
}
