package session

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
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
	res := &SetupResult{}
	err := runSetupPipeline(ctx, []Phase{
		recordingPhase("create", &ran, nil),
		recordingPhase("wait", &ran, func() error { cancel(); return ctx.Err() }),
		recordingPhase("later", &ran, func() error { reached = true; return nil }),
	}, res)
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
	res := &SetupResult{}
	err := runSetupPipeline(ctx, []Phase{
		recordingPhase("create", &ran, func() error { cancel(); return nil }),
	}, res)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if want := []string{"create"}; !reflect.DeepEqual(ran, want) {
		t.Errorf("teardowns ran %v, want %v", ran, want)
	}
}

// A terminal Ctrl+C kills the phase's incus child too, so the phase can fail
// before ctx is cancelled; the teardown still sees the cancellation.
func TestRunSetupPipeline_PhaseKilledBeforeCancelTearsDown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var cancelled []bool
	res := &SetupResult{}
	err := runSetupPipeline(ctx, []Phase{
		PhaseFunc{PhaseName: "create", RunFn: func(context.Context) (Teardown, error) {
			time.AfterFunc(signalGrace/4, cancel)
			return func() { cancelled = append(cancelled, ctx.Err() != nil) }, errors.New("signal: interrupt")
		}},
	}, res)
	if err == nil {
		t.Fatal("expected the phase error")
	}
	if want := []bool{true}; !reflect.DeepEqual(cancelled, want) {
		t.Errorf("teardown runs (ctx cancelled) = %v, want %v", cancelled, want)
	}
}

// A failure before any container exists has nothing to tear down, so it does
// not wait for a signal.
func TestRunSetupPipeline_FailureBeforeTeardownReturnsAtOnce(t *testing.T) {
	start := time.Now()
	res := &SetupResult{}
	err := runSetupPipeline(context.Background(), []Phase{
		PhaseFunc{PhaseName: "resolve-image", RunFn: func(context.Context) (Teardown, error) {
			return nil, errors.New("image not found")
		}},
	}, res)
	if err == nil {
		t.Fatal("expected the phase error")
	}
	if waited := time.Since(start); waited >= signalGrace {
		t.Errorf("returned after %v, want less than signalGrace (%v)", waited, signalGrace)
	}
}

func TestRunSetupPipeline_FailureWithoutSignalTearsDown(t *testing.T) {
	var ran []string
	res := &SetupResult{}
	err := runSetupPipeline(context.Background(), []Phase{
		recordingPhase("create", &ran, nil),
		recordingPhase("wait", &ran, func() error { return errors.New("not ready") }),
	}, res)
	if err == nil || err.Error() != "wait: not ready" {
		t.Fatalf("err = %v, want the phase error", err)
	}
	if want := []string{"wait", "create"}; !reflect.DeepEqual(ran, want) {
		t.Errorf("teardowns ran %v, want %v", ran, want)
	}
	if res.Undo != nil {
		t.Error("an undo was stored although the teardown already ran")
	}
}

// A successful run stores its teardowns on the result as one undo, so a step
// that fails after Setup can still reverse the container start.
func TestRunSetupPipeline_SuccessStoresUndo(t *testing.T) {
	var ran []string
	res := &SetupResult{}
	if err := runSetupPipeline(context.Background(), []Phase{
		recordingPhase("create", &ran, nil),
		recordingPhase("wait", &ran, nil),
	}, res); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	if res.Undo == nil {
		t.Fatal("no undo stored on the result")
	}
	if len(ran) != 0 {
		t.Fatalf("teardowns ran %v during a successful run", ran)
	}
	res.Undo()
	if want := []string{"wait", "create"}; !reflect.DeepEqual(ran, want) {
		t.Errorf("teardowns ran %v, want %v", ran, want)
	}
	res.Undo()
	if want := []string{"wait", "create"}; !reflect.DeepEqual(ran, want) {
		t.Errorf("a second undo ran %v, want no further teardowns", ran)
	}
}

// A fresh launch that fails after the host-side immutable flags are set (here
// the start) clears them and removes the container, with no signal — for a
// persistent session's fresh container too — and lifts the boot isolation
// with it, so a launch that fails before the address wait leaves no chains.
func TestRunSetupPipeline_FailedStartClearsImmutableAndRemovesContainer(t *testing.T) {
	for _, tc := range []struct {
		name, container string
		persistent      bool
	}{
		{"ephemeral", "fsi-1", false},
		{"persistent", "fsp-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakeLimitsIncusCases(t, tc.container, "config: {}\ndevices: {}\n", "STOPPED",
				`  *" start "*) echo "Error: start failed" >&2; exit 1 ;;
`)
			sudoLog := fakeLiftSudo(t)
			ws := t.TempDir()
			t.Cleanup(func() { RemoveImmutable(tc.container, func(string) {}) })
			vscode := filepath.Join(ws, ".vscode")
			if err := os.MkdirAll(vscode, 0o755); err != nil {
				t.Fatal(err)
			}
			var logs []string
			opts := SetupOptions{WorkspacePath: ws, Persistent: tc.persistent, Logger: func(s string) { logs = append(logs, s) }}
			opts.Security.ProtectedPaths = []string{".vscode"}
			opts.Security.HostImmutable = true
			st := &setupState{
				opts:   opts,
				image:  "coi-default",
				result: &SetupResult{ContainerName: tc.container, Manager: container.NewManager(tc.container)},
			}

			err := runSetupPipeline(context.Background(), []Phase{phase("create-container", st.phaseCreateContainer)}, st.result)
			if err == nil || !strings.Contains(err.Error(), "failed to start container") {
				t.Fatalf("err = %v, want the start error", err)
			}
			if got, want := lifecycleCalls(t, logPath), []string{"delete " + tc.container + " --force"}; !reflect.DeepEqual(got, want) {
				t.Errorf("incus calls = %q, want %q", got, want)
			}
			if !bootIsolationLifted(t, sudoLog, tc.container) {
				t.Errorf("the failed launch left the boot isolation behind; sudo calls:\n%s", readOrEmpty(sudoLog))
			}
			if !slices.Contains(logs, "Launch failed, removing the container...") {
				t.Errorf("no failed-launch line; logs:\n%s", strings.Join(logs, "\n"))
			}
			if !slices.Contains(logs, "Host-side immutable protection applied: 1") {
				t.Skip("CAP_LINUX_IMMUTABLE not available: the immutable flags were never set")
			}
			if loadImmutableManifest(tc.container) != nil {
				t.Error("immutable manifest kept after the failed launch")
			}
			if err := os.WriteFile(filepath.Join(vscode, "probe"), []byte("x"), 0o644); err != nil {
				t.Errorf(".vscode still immutable after the failed launch: %v", err)
			}
		})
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

// fakeLiftSudo puts a logging `sudo` fake on PATH and enables the sudo paths
// in the network package, so a teardown's nft deletes are observable in the
// returned log.
func fakeLiftSudo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sudo")
	script := "#!/bin/sh\necho \"sudo $*\" >> " + logPath + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := network.SudoEnabled()
	network.SetSudoAllowed(true)
	t.Cleanup(func() { network.SetSudoAllowed(prev) })
	return logPath
}

// bootIsolationLifted reports whether the sudo log shows both chains the
// boot isolation installed being deleted for the container.
func bootIsolationLifted(t *testing.T, sudoLog, name string) bool {
	t.Helper()
	log := readOrEmpty(sudoLog)
	return strings.Contains(log, "nft delete chain netdev coi coi-boot-"+name) &&
		strings.Contains(log, "nft delete chain bridge coi coi-iso-"+name)
}

// readOrEmpty returns the file's content, or "" when it cannot be read.
func readOrEmpty(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// The teardown lifts the boot isolation once the container is gone or
// positively stopped — by it or by an interrupted wait restart before it —
// the chains are host state keyed by name and would outlive it. It keeps
// them when it could not stop or delete the container: running without
// isolation is the worse failure.
func TestLaunchTeardown(t *testing.T) {
	for _, tc := range []struct {
		name, status                 string
		created, persistent, protect bool
		want                         []string
		wantNetTeardown, wantLift    bool
	}{
		{"created ephemeral is removed", "RUNNING", true, false, false, []string{"delete lt-1 --force"}, true, true},
		{"created persistent is removed", "RUNNING", true, true, false, []string{"delete lt-1 --force"}, true, true},
		{"created delete-protected is stopped and kept", "RUNNING", true, true, true, []string{"stop lt-1 --force"}, false, true},
		{"restarted persistent is stopped and kept", "RUNNING", false, true, false, []string{"stop lt-1 --force"}, false, true},
		{"restarted --container is stopped and kept", "RUNNING", false, false, false, []string{"stop lt-1 --force"}, false, true},
		{"stopped persistent is left alone and unchained", "STOPPED", false, true, false, nil, false, true},
		{"stopping container keeps its chains", "STOPPING", false, true, false, nil, false, false},
		{"container in an error state keeps its chains", "ERROR", false, true, false, nil, false, false},
		{"absent container is left alone and unchained", "", true, false, false, nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakeLimitsIncusStatus(t, "lt-1", "config: {}\ndevices: {}\n", tc.status)
			sudoLog := fakeLiftSudo(t)
			net := &fakeNetworkManager{}
			st := &setupState{
				opts:   SetupOptions{Persistent: tc.persistent, DeleteProtection: tc.protect, Logger: func(string) {}},
				result: &SetupResult{ContainerName: "lt-1", Manager: container.NewManager("lt-1"), NetworkManager: net},
			}
			st.launchTeardown(context.Background(), tc.created)()
			if got := lifecycleCalls(t, logPath); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("incus calls = %q, want %q", got, tc.want)
			}
			if got := net.teardownCalls == 1; got != tc.wantNetTeardown {
				t.Errorf("network teardown calls = %d, want it %v", net.teardownCalls, tc.wantNetTeardown)
			}
			if lifted := bootIsolationLifted(t, sudoLog, "lt-1"); lifted != tc.wantLift {
				t.Errorf("boot isolation lifted = %v, want %v; sudo calls:\n%s", lifted, tc.wantLift, readOrEmpty(sudoLog))
			}
		})
	}
}

// A container the teardown could not stop keeps its boot isolation: it may
// still be running, and running unisolated is the worse failure.
func TestLaunchTeardown_StopFailureKeepsIsolation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeLimitsIncusCases(t, "lt-2", "config: {}\ndevices: {}\n", "RUNNING",
		`  *" stop "* ) echo "Error: stop failed" >&2; exit 1 ;;
`)
	sudoLog := fakeLiftSudo(t)
	var logs []string
	st := &setupState{
		opts:   SetupOptions{Logger: func(s string) { logs = append(logs, s) }},
		result: &SetupResult{ContainerName: "lt-2", Manager: container.NewManager("lt-2")},
	}
	st.launchTeardown(context.Background(), false)()
	if !slices.Contains(logs, "Warning: Failed to stop container: exit status 1") {
		t.Errorf("no failed-stop warning; logs:\n%s", strings.Join(logs, "\n"))
	}
	if bootIsolationLifted(t, sudoLog, "lt-2") {
		t.Errorf("the boot isolation was lifted after a failed stop; sudo calls:\n%s", readOrEmpty(sudoLog))
	}
}

// A container the teardown could not delete keeps its boot isolation too:
// the failed delete may have left it running.
func TestLaunchTeardown_DeleteFailureKeepsIsolation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeLimitsIncusCases(t, "lt-4", "config: {}\ndevices: {}\n", "RUNNING",
		`  *" delete "* ) echo "Error: delete failed" >&2; exit 1 ;;
`)
	sudoLog := fakeLiftSudo(t)
	var logs []string
	st := &setupState{
		opts:   SetupOptions{Logger: func(s string) { logs = append(logs, s) }},
		result: &SetupResult{ContainerName: "lt-4", Manager: container.NewManager("lt-4")},
	}
	st.launchTeardown(context.Background(), true)()
	if !slices.Contains(logs, "Warning: Failed to delete container: exit status 1: Error: delete failed") {
		t.Errorf("no failed-delete warning; logs:\n%s", strings.Join(logs, "\n"))
	}
	if bootIsolationLifted(t, sudoLog, "lt-4") {
		t.Errorf("the boot isolation was lifted after a failed delete; sudo calls:\n%s", readOrEmpty(sudoLog))
	}
}

// A stop or delete that reports a failure although the container went down (a
// second Ctrl+C killed the first incus child after Incus took the request)
// still lifts.
func TestLaunchTeardown_FailedCallOnDownContainerLifts(t *testing.T) {
	for _, tc := range []struct {
		name, call, after string
		created           bool
	}{
		{"deleted", "delete", "", true},
		{"stopped", "stop", "lt-5,STOPPED", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			fakeLimitsIncusCases(t, "lt-5", "config: {}\ndevices: {}\n", "RUNNING",
				`  *" `+tc.call+` "*) touch "$d/down"; echo "Error: failed" >&2; exit 1 ;;
  *"--columns=ns"*) if [ -f "$d/down" ]; then echo "`+tc.after+`"; else echo lt-5,RUNNING; fi ;;
`)
			sudoLog := fakeLiftSudo(t)
			st := &setupState{
				opts:   SetupOptions{Logger: func(string) {}},
				result: &SetupResult{ContainerName: "lt-5", Manager: container.NewManager("lt-5")},
			}
			st.launchTeardown(context.Background(), tc.created)()
			if !bootIsolationLifted(t, sudoLog, "lt-5") {
				t.Errorf("the %s container kept its boot isolation; sudo calls:\n%s", tc.name, readOrEmpty(sudoLog))
			}
		})
	}
}

// The teardown names the cause: a ctx cancelled by the time it runs (a signal
// arrives after the teardown is registered) is an interrupted launch.
func TestLaunchTeardown_NamesTheCause(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		interrupted, protect bool
		want                 string
	}{
		{"failed, removed", false, false, "Launch failed, removing the container..."},
		{"interrupted, removed", true, false, "Launch interrupted, removing the container..."},
		{"failed, kept", false, true, "Launch failed, stopping the container (kept)..."},
		{"interrupted, kept", true, true, "Launch interrupted, stopping the container (kept)..."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			fakeLimitsIncusStatus(t, "lt-3", "config: {}\ndevices: {}\n", "RUNNING")
			var logs []string
			st := &setupState{
				opts:   SetupOptions{Persistent: tc.protect, DeleteProtection: tc.protect, Logger: func(s string) { logs = append(logs, s) }},
				result: &SetupResult{ContainerName: "lt-3", Manager: container.NewManager("lt-3")},
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			td := st.launchTeardown(ctx, true)
			if tc.interrupted {
				cancel()
			}
			td()
			if !slices.Contains(logs, tc.want) {
				t.Errorf("logs = %q, want %q", logs, tc.want)
			}
		})
	}
}

// A container that stops during boot: when the failed launch removes it, the
// error does not send the user to its start log.
func TestPhaseWaitReady_StoppedDuringBootHint(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		skipLaunch, persistent bool
		protect                bool
		wantHint               bool
	}{
		{"created, removed", false, false, false, false},
		{"created persistent, removed", false, true, false, false},
		{"created delete-protected, kept", false, true, true, true},
		{"reused, kept", true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			fakeLimitsIncusCases(t, "sdb-1", "config: {}\ndevices: {}\n", "STOPPED",
				`  *" exec "*) echo "Error: Instance is not running" >&2; exit 1 ;;
`)
			st := &setupState{
				opts:       SetupOptions{Persistent: tc.persistent, DeleteProtection: tc.protect, ReadyTimeout: 5, Logger: func(string) {}},
				result:     &SetupResult{ContainerName: "sdb-1", Manager: container.NewManager("sdb-1")},
				skipLaunch: tc.skipLaunch,
			}
			_, err := st.phaseWaitReady(context.Background())
			if !errors.Is(err, ErrStoppedDuringBoot) {
				t.Fatalf("err = %v, want ErrStoppedDuringBoot", err)
			}
			if got := strings.Contains(err.Error(), "incus info --show-log"); got != tc.wantHint {
				t.Errorf("start log hint = %v, want %v: %v", got, tc.wantHint, err)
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
// once. The exists and running checks are the same `incus list` shape, so the
// kill position counts matching calls: 1 is the exists check, 2 the running
// one.
func TestLaunchTeardown_RetriesAKilledCall(t *testing.T) {
	for _, tc := range []struct {
		name, killed, retryOut string
		kill                   int
		protect                bool
		want                   []string
	}{
		{"exists check", `*"list "*"--columns=ns"`, "lt-2", 1, false, []string{"delete lt-2 --force"}},
		{"delete", `*"delete "*`, "", 1, false, []string{"delete lt-2 --force", "delete lt-2 --force"}},
		{"running check", `*"list "*"--columns=ns"`, "lt-2,RUNNING", 2, true, []string{"stop lt-2 --force"}},
		{"stop", `*"stop "*`, "", 1, true, []string{"stop lt-2 --force", "stop lt-2 --force"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakeLimitsIncusCases(t, "lt-2", "config: {}\ndevices: {}\n", "RUNNING",
				"  "+tc.killed+`) c=$(cat "$d/killed" 2>/dev/null || echo 0); c=$((c+1)); echo $c > "$d/killed"; [ "$c" -ne `+strconv.Itoa(tc.kill)+` ] || exit 130; echo "`+tc.retryOut+`" ;;
`)
			st := &setupState{
				opts:   SetupOptions{Persistent: tc.protect, DeleteProtection: tc.protect, Logger: func(string) {}},
				result: &SetupResult{ContainerName: "lt-2", Manager: container.NewManager("lt-2")},
			}
			st.launchTeardown(context.Background(), true)()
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
