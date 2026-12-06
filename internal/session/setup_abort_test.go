package session

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
)

// recordingPhase returns a phase whose teardown appends name to *ran, after
// running fn (if set) as its body.
func recordingPhase(name string, ran *[]string, fn func() error) Phase {
	return PhaseFunc{PhaseName: name, RunFn: func(context.Context) (Teardown, error) {
		var err error
		if fn != nil {
			err = fn()
		}
		return func() { *ran = append(*ran, name) }, err
	}}
}

func TestRunSetupPipeline_CancelRunsTeardownsInOrder(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ran []string
	reached := false
	err := runSetupPipeline(ctx, []Phase{
		recordingPhase("create", &ran, nil),
		recordingPhase("wait", &ran, func() error { cancel(); return ctx.Err() }),
		recordingPhase("later", &ran, func() error { reached = true; return nil }),
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if reached {
		t.Error("a phase after the cancellation ran")
	}
	if want := []string{"wait", "create"}; !reflect.DeepEqual(ran, want) {
		t.Errorf("teardowns ran %v, want %v", ran, want)
	}
}

func TestRunSetupPipeline_CancelAfterLastPhaseFailsAndTearsDown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ran []string
	err := runSetupPipeline(ctx, []Phase{
		recordingPhase("create", &ran, func() error { cancel(); return nil }),
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if want := []string{"create"}; !reflect.DeepEqual(ran, want) {
		t.Errorf("teardowns ran %v, want %v", ran, want)
	}
}

// A terminal Ctrl+C kills the phase's incus child too, so the phase can fail
// before ctx is cancelled.
func TestRunSetupPipeline_PhaseKilledBeforeCancelTearsDown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ran []string
	err := runSetupPipeline(ctx, []Phase{
		recordingPhase("create", &ran, func() error {
			time.AfterFunc(signalGrace/4, cancel)
			return errors.New("signal: interrupt")
		}),
	})
	if err == nil {
		t.Fatal("expected the phase error")
	}
	if want := []string{"create"}; !reflect.DeepEqual(ran, want) {
		t.Errorf("teardowns ran %v, want %v", ran, want)
	}
}

// A failure before any container exists has nothing to tear down, so it does
// not wait for a signal.
func TestRunSetupPipeline_FailureBeforeTeardownReturnsAtOnce(t *testing.T) {
	start := time.Now()
	err := runSetupPipeline(context.Background(), []Phase{
		PhaseFunc{PhaseName: "resolve-image", RunFn: func(context.Context) (Teardown, error) {
			return nil, errors.New("image not found")
		}},
	})
	if err == nil {
		t.Fatal("expected the phase error")
	}
	if waited := time.Since(start); waited >= signalGrace {
		t.Errorf("returned after %v, want less than signalGrace (%v)", waited, signalGrace)
	}
}

func TestRunSetupPipeline_FailureWithoutSignalKeepsContainer(t *testing.T) {
	var ran []string
	err := runSetupPipeline(context.Background(), []Phase{
		recordingPhase("create", &ran, nil),
		recordingPhase("wait", &ran, func() error { return errors.New("not ready") }),
	})
	if err == nil {
		t.Fatal("expected the phase error")
	}
	if len(ran) != 0 {
		t.Errorf("teardowns ran %v without a signal", ran)
	}
}

// lifecycleCalls returns the logged incus stop and delete calls.
func lifecycleCalls(t *testing.T, logPath string) []string {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		line = strings.TrimPrefix(line, "--project default ")
		if strings.HasPrefix(line, "stop ") || strings.HasPrefix(line, "delete ") {
			out = append(out, line)
		}
	}
	return out
}

func TestLaunchTeardown(t *testing.T) {
	for _, tc := range []struct {
		name, status        string
		created, persistent bool
		want                []string
		wantNetTeardown     bool
	}{
		{"created ephemeral is removed", "RUNNING", true, false, []string{"delete lt-1 --force"}, true},
		{"created persistent is stopped and kept", "RUNNING", true, true, []string{"stop lt-1 --force"}, false},
		{"restarted persistent is stopped and kept", "RUNNING", false, true, []string{"stop lt-1 --force"}, false},
		{"restarted --container is stopped and kept", "RUNNING", false, false, []string{"stop lt-1 --force"}, false},
		{"stopped persistent is left alone", "STOPPED", false, true, nil, false},
		{"absent container is left alone", "", true, false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakeLimitsIncusStatus(t, "lt-1", "config: {}\ndevices: {}\n", tc.status)
			net := &fakeNetworkManager{}
			st := &setupState{
				opts:   SetupOptions{Persistent: tc.persistent, Logger: func(string) {}},
				result: &SetupResult{ContainerName: "lt-1", Manager: container.NewManager("lt-1"), NetworkManager: net},
			}
			st.launchTeardown(tc.created)()
			if got := lifecycleCalls(t, logPath); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("incus calls = %q, want %q", got, tc.want)
			}
			if got := net.teardownCalls == 1; got != tc.wantNetTeardown {
				t.Errorf("network teardown calls = %d, want it %v", net.teardownCalls, tc.wantNetTeardown)
			}
		})
	}
}

// A create that fails part way can still leave the container, so the phase
// hands back its teardown with the error.
func TestPhaseCreateContainer_FailedCreateReturnsTeardown(t *testing.T) {
	fakeUnreachableIncus(t)
	st := &setupState{
		opts:   SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}},
		result: &SetupResult{ContainerName: "pcc-fail", Manager: container.NewManager("pcc-fail")},
	}
	td, err := st.phaseCreateContainer(context.Background())
	if err == nil {
		t.Fatal("expected the create error")
	}
	if td == nil {
		t.Error("no teardown returned for the failed create")
	}
}

// A second Ctrl+C kills the teardown's own incus child; each call is retried
// once.
func TestLaunchTeardown_RetriesAKilledCall(t *testing.T) {
	for _, tc := range []struct {
		name, killed, retryOut string
		persistent             bool
		want                   []string
	}{
		{"exists check", `*"list "*"--columns=n"`, "lt-2", false, []string{"delete lt-2 --force"}},
		{"delete", `*"delete "*`, "", false, []string{"delete lt-2 --force", "delete lt-2 --force"}},
		{"running check", `*"list "*"--columns=ns"`, "lt-2,RUNNING", true, []string{"stop lt-2 --force"}},
		{"stop", `*"stop "*`, "", true, []string{"stop lt-2 --force", "stop lt-2 --force"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakeLimitsIncusCases(t, "lt-2", "config: {}\ndevices: {}\n", "RUNNING",
				"  "+tc.killed+`) [ -f "$d/killed" ] || { touch "$d/killed"; exit 130; }; echo "`+tc.retryOut+`" ;;
`)
			st := &setupState{
				opts:   SetupOptions{Persistent: tc.persistent, Logger: func(string) {}},
				result: &SetupResult{ContainerName: "lt-2", Manager: container.NewManager("lt-2")},
			}
			st.launchTeardown(true)()
			if got := lifecycleCalls(t, logPath); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("incus calls = %q, want %q", got, tc.want)
			}
		})
	}
}

// A restart that fails part way can leave the container running, so the
// phase hands back its teardown with the error.
func TestPhaseReconcileExisting_FailedRestartReturnsTeardown(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeLimitsIncusCases(t, "pre-fail", "config: {}\ndevices: {}\n", "STOPPED",
		`  *" start "*) echo "Error: start failed" >&2; exit 1 ;;
`)
	st := &setupState{
		opts:   SetupOptions{WorkspacePath: t.TempDir(), Persistent: true, Logger: func(string) {}},
		result: &SetupResult{ContainerName: "pre-fail", Manager: container.NewManager("pre-fail")},
	}
	td, err := st.phaseReconcileExisting(context.Background())
	if err == nil {
		t.Fatal("expected the restart error")
	}
	if td == nil {
		t.Error("no teardown returned for the failed restart")
	}
}
