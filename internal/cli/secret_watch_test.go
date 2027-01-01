package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

// maskedContainerYAML is the config of a container whose workspace ws has a
// masked .env.
func maskedContainerYAML(ws string) string {
	return "config: {}\ndevices:\n  workspace:\n    path: /workspace\n    source: " + ws +
		"\n    type: disk\n  mask-1:\n    path: /workspace/.env\n    source: /masks/empty-file\n    readonly: \"true\"\n    type: disk\n"
}

// codeUserCase is a fakeIncusCases line that answers the code user's uid.
const codeUserCase = `  *"-- id -u "*) echo 1000 ;;
`

// maskedWorkspace returns a workspace with an .env.
func maskedWorkspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return ws
}

// waitForCall waits until the fake incus has logged want.
func waitForCall(t *testing.T, logPath, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, _ := os.ReadFile(logPath)
		if strings.Contains(string(b), want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q in the incus calls:\n%s", want, b)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// captureSupervisorState makes a supervisor start record its state.
func captureSupervisorState(t *testing.T) (paths *[]string, states *[]supervisorState) {
	t.Helper()
	paths, states = new([]string), new([]supervisorState)
	prev := startSupervisorProcess
	t.Cleanup(func() { startSupervisorProcess = prev })
	startSupervisorProcess = func(_, statePath, _ string) error {
		state, err := readSupervisorState(statePath)
		*paths, *states = append(*paths, statePath), append(*states, state)
		return err
	}
	return paths, states
}

func TestSecretMaskState(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	since := time.Now()
	a := &App{cfg: &config.Config{Security: config.SecurityConfig{SecretPaths: []string{".env"}}}}

	fakeIncusCases(t, "state-masked", maskedContainerYAML("/ws"), "", "")
	if got := a.secretMaskState("state-masked", since); got == nil || !got.Since.Equal(since) {
		t.Errorf("state = %+v, want one with Since", got)
	}
	logPath := fakeIncusCases(t, "state-none", "config: {}\ndevices: {}\n", "", "")
	if got := a.secretMaskState("state-none", since); got != nil {
		t.Errorf("state = %+v without masks, want nil", got)
	}
	_ = os.Remove(logPath)
	if got := (&App{cfg: &config.Config{}}).secretMaskState("state-off", since); got != nil {
		t.Errorf("state = %+v without secret_paths, want nil", got)
	}
	if _, err := os.Stat(logPath); err == nil {
		t.Error("incus was asked without secret_paths")
	}
	fakeIncusCases(t, "state-reused", maskedContainerYAML("/ws"), "", "")
	if got := (&App{cfg: &config.Config{}}).secretMaskState("state-reused", time.Time{}); got == nil {
		t.Error("no state for a running container with masks, started without a record")
	}
}

// coi shell hands the watch to the supervisor even with monitoring off, and
// runs it itself when the supervisor cannot start.
func TestStartMonitoringPhase_WatchesSecretMasks(t *testing.T) {
	newShell := func(name, ws string) (*App, *shellState) {
		off := false
		cfg := &config.Config{Monitoring: config.MonitoringConfig{Enabled: &off}, Security: config.SecurityConfig{SecretPaths: []string{".env"}}}
		return &App{cfg: cfg}, &shellState{absWorkspace: ws, result: &session.SetupResult{
			ContainerName: name, Logger: logger.NewDiscard(), SecurityAppliedAt: time.Now().Add(-time.Hour),
		}}
	}
	t.Run("supervisor", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		ws := maskedWorkspace(t)
		fakeIncusCases(t, "shell-masks", maskedContainerYAML(ws), "RUNNING", "")
		_, states := captureSupervisorState(t)
		a, s := newShell("shell-masks", ws)
		stderr := captureOutput(t, &os.Stderr, func() {
			if _, err := a.startMonitoringPhase(s).Run(t.Context()); err != nil {
				t.Error(err)
			}
		})
		if len(*states) != 1 || (*states)[0].SecretMasks == nil || !(*states)[0].SecretMasks.Since.Equal(s.result.SecurityAppliedAt) || (*states)[0].MasksOnly {
			t.Errorf("supervisor states = %+v, want one with the masks", *states)
		}
		if !strings.Contains(stderr, "Running the secret_paths watch until the container stops") {
			t.Errorf("stderr = %q", stderr)
		}
	})
	t.Run("no supervisor", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		ws := maskedWorkspace(t)
		logPath := fakeIncusCases(t, "shell-fallback", maskedContainerYAML(ws), "RUNNING", "")
		prev := startSupervisorProcess
		t.Cleanup(func() { startSupervisorProcess = prev })
		startSupervisorProcess = func(_, _, _ string) error { return errors.New("no supervisor") }
		a, s := newShell("shell-fallback", ws)
		teardown, err := a.startMonitoringPhase(s).Run(t.Context())
		if err != nil || teardown == nil {
			t.Fatalf("teardown = %v, err = %v, want a teardown that stops the watch", teardown != nil, err)
		}
		// .env is newer than SecurityAppliedAt, so the watch masks it at once.
		waitForCall(t, logPath, "pause shell-fallback")
		teardown()
	})
}

func TestStartMonitoringRunPhase_WatchesSecretMasks(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := maskedWorkspace(t)
	logPath := fakeIncusCases(t, "run-masks", maskedContainerYAML(ws), "RUNNING", codeUserCase)
	off := false
	a := &App{cfg: &config.Config{Monitoring: config.MonitoringConfig{Enabled: &off}, Security: config.SecurityConfig{SecretPaths: []string{".env"}}}}
	stderr := captureOutput(t, &os.Stderr, func() {
		teardown, err := a.startMonitoringRunPhase(&runState{containerName: "run-masks", absWorkspace: ws, securityAppliedAt: time.Now().Add(-time.Hour)}).Run(t.Context())
		if err != nil || teardown == nil {
			t.Errorf("teardown = %v, err = %v, want a teardown that stops the watch", teardown != nil, err)
			return
		}
		waitForCall(t, logPath, "tmux list-clients")
		teardown()
	})
	if !strings.Contains(stderr, "Replaced on the host and hidden again: .env. The container may have read the new content for a moment.") {
		t.Errorf("stderr = %q, want the report", stderr)
	}
}

// Both launches of coi run record when the masks were set.
func TestLaunchContainerRunPhase_RecordsWhenMasksWereSet(t *testing.T) {
	for _, status := range []string{"", "STOPPED"} {
		t.Run("status="+status, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			ws, name := maskedWorkspace(t), "run-since"+strings.ToLower(status)
			fakeIncusCases(t, name, maskedContainerYAML(ws), status, "")
			cfg := config.GetDefaultConfig()
			cfg.Network.Mode = config.NetworkModeOpen
			cfg.Security.DisableProtection = true
			before := time.Now()
			s := &runState{absWorkspace: ws, containerName: name, img: "coi-default", slot: 1}
			if _, err := (&App{cfg: cfg, persistent: status != ""}).launchContainerRunPhase(s).Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			if s.securityAppliedAt.Before(before) {
				t.Errorf("securityAppliedAt = %v, want the time of this launch", s.securityAppliedAt)
			}
		})
	}
}

// coi container start has no session, so it starts a supervisor for the
// masks alone; the session supervisor's lock and state file stay free.
func TestContainerStart_WatchesSecretMasks(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	const name = "coi-abc12345-7"
	paths, states := captureSupervisorState(t)
	start := func(yaml string) {
		t.Helper()
		fakeIncusCases(t, name, yaml, "STOPPED", "")
		captureOutput(t, &os.Stderr, func() {
			if err := executeArgs(t, "container", "start", name); err != nil {
				t.Error(err)
			}
		})
	}
	before := time.Now()
	start(maskedContainerYAML(t.TempDir()))
	if len(*states) != 1 || !(*states)[0].MasksOnly || (*states)[0].SecretMasks == nil || (*states)[0].SecretMasks.Since.Before(before) {
		t.Fatalf("supervisor states = %+v, want one for the masks only", *states)
	}
	if own, _, _ := supervisorPaths(name); (*paths)[0] == own {
		t.Errorf("state path %s is the session supervisor's", own)
	}

	start("config: {}\ndevices: {}\n")
	if len(*states) != 1 {
		t.Error("a supervisor was started for a container without masks")
	}
}

// Each start records its masks, so that supervisors of an earlier start
// notice it.
func TestSecretMaskState_RecordsTheStart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const name = "record-masks"
	first := time.Now()
	on := &App{cfg: &config.Config{Security: config.SecurityConfig{SecretPaths: []string{".env"}}}}
	off := &App{cfg: &config.Config{}}
	fakeIncusCases(t, name, maskedContainerYAML("/ws"), "", "")

	off.secretMaskState(name, first)
	path, err := secretMaskRecordPath(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a container that never had masks got a record")
	}
	if _, changed := secretMasksChanged(name, nil); changed {
		t.Error("changed without a record")
	}
	state := on.secretMaskState(name, first)
	if _, changed := secretMasksChanged(name, state); changed {
		t.Error("changed right after the start")
	}
	if masks, changed := secretMasksChanged(name, nil); !changed || masks == nil {
		t.Errorf("masks = %v, changed = %v for a supervisor without masks", masks, changed)
	}
	if again := on.secretMaskState(name, time.Time{}); !again.Since.Equal(first) {
		t.Errorf("Since = %v for a container that was not started, want the recorded %v", again.Since, first)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, changed := secretMasksChanged(name, state); changed {
		t.Error("changed while the record is being written")
	}
	second := first.Add(time.Second)
	on.secretMaskState(name, second)
	if masks, changed := secretMasksChanged(name, state); !changed || masks == nil || !masks.Since.Equal(second) {
		t.Errorf("masks = %+v, changed = %v after another start", masks, changed)
	}
	if got := off.secretMaskState(name, time.Time{}); got == nil || !got.Since.Equal(second) {
		t.Errorf("state = %+v for a running container that keeps its masks without secret_paths", got)
	}
	third := second.Add(time.Second)
	if got := off.secretMaskState(name, third); got == nil || !got.Since.Equal(third) {
		t.Errorf("state = %+v for a restarted container that kept its masks", got)
	}
	fakeIncusCases(t, name, "config: {}\ndevices: {}\n", "", "")
	if _, err := container.IncusOutput("start", name); err != nil { // drops the config cache
		t.Fatal(err)
	}
	off.secretMaskState(name, third)
	if masks, changed := secretMasksChanged(name, state); !changed || masks != nil {
		t.Errorf("masks = %+v, changed = %v after a start without masks", masks, changed)
	}
}

// A stop and start can be over between two polls: then the supervisor that
// was started for the masks alone leaves the container to the new one, which
// stays. They run one after the other here: each sets process-wide config.
func TestRunSupervisor_MasksOnlyEndsAfterAnotherStart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const name = "sup-restart"
	stopped := filepath.Join(t.TempDir(), "stopped")
	fakeIncusCases(t, name, maskedContainerYAML(maskedWorkspace(t)), "", `  *"--columns=ns"*) if [ -f `+stopped+` ]; then echo "`+name+`,Stopped"; else echo "`+name+`,Running"; fi ;;
`+codeUserCase)
	first := &secretMaskState{Since: time.Now()}
	second := &secretMaskState{Since: first.Since.Add(time.Second)}
	recordSecretMasks(name, second)
	run := func(masks *secretMaskState) chan error {
		t.Helper()
		statePath := filepath.Join(t.TempDir(), "state.json")
		if err := writeSupervisorState(statePath, supervisorState{ContainerName: name, MasksOnly: true, SecretMasks: masks}); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- runSupervisor(statePath) }()
		return done
	}
	ended := run(first)
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the supervisor of the earlier start still runs")
		if err := os.WriteFile(stopped, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		<-ended
		return
	}

	stays := run(second)
	select {
	case err := <-stays:
		t.Fatalf("the supervisor of the latest start ended: %v", err)
	case <-time.After(supervisorPollInterval + 500*time.Millisecond):
	}
	if err := os.WriteFile(stopped, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-stays; err != nil {
		t.Error(err)
	}
}

// A session's supervisor has more to do, so it stays and watches the masks of
// the new start.
func TestRunSupervisor_SessionWatchesTheMasksOfAnotherStart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const name = "sup-session-restart"
	stopped := filepath.Join(t.TempDir(), "stopped")
	logPath := fakeIncusCases(t, name, maskedContainerYAML(maskedWorkspace(t)), "", `  *"--columns=ns"*) if [ -f `+stopped+` ]; then echo "`+name+`,Stopped"; else echo "`+name+`,Running"; fi ;;
`+codeUserCase)
	statePath, _, err := supervisorPaths(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSupervisorState(statePath, supervisorState{ContainerName: name}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- runSupervisor(statePath) }()
	waitForCall(t, logPath, "--columns=ns")
	// .env is newer than this start, so the watch masks it at once.
	(&App{cfg: &config.Config{Security: config.SecurityConfig{SecretPaths: []string{".env"}}}}).secretMaskState(name, time.Now().Add(-time.Hour))
	waitForCall(t, logPath, "-X PATCH")
	if err := os.WriteFile(stopped, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// A supervisor for the masks alone runs beside a session's supervisor.
func TestRunSupervisor_WatchesSecretMasks(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := maskedWorkspace(t)
	const name = "sup-masks"
	statePath, lockPath, err := supervisorPaths(name)
	if err != nil {
		t.Fatal(err)
	}
	held, err := lockSupervisor(lockPath)
	if err != nil || held == nil {
		t.Fatalf("lock = %v, %v", held, err)
	}
	defer held.Close()
	data, err := json.Marshal(supervisorState{ContainerName: name, MasksOnly: true, SecretMasks: &secretMaskState{Since: time.Now().Add(-time.Hour)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	stopped := filepath.Join(t.TempDir(), "stopped")
	logPath := fakeIncusCases(t, name, maskedContainerYAML(ws), "", `  *"--columns=ns"*) if [ -f `+stopped+` ]; then echo "`+name+`,Stopped"; else echo "`+name+`,Running"; fi ;;
`+codeUserCase)
	done := make(chan error, 1)
	go func() { done <- runSupervisor(statePath) }()
	waitForCall(t, logPath, "tmux list-clients")
	if err := os.WriteFile(stopped, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	log, _ := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".coi", "logs", name+".stderr.log"))
	if !strings.Contains(string(log), "[security] Replaced on the host and hidden again: .env.") {
		t.Errorf("session log = %q, want the report", log)
	}
}

// A frozen coi container with secret masks is resumed only once they are set
// again, by coi unfreeze and by coi container start.
func TestResume_HidesSecretsFirst(t *testing.T) {
	slot := 10
	for _, args := range [][]string{{"unfreeze"}, {"container", "start"}} {
		for _, tt := range []struct {
			name      string
			prefix    string
			masks     bool
			patchFail bool
			wantHide  bool
			wantStart bool
		}{
			{name: "masks", prefix: "coi-abc12345-", masks: true, wantHide: true, wantStart: true},
			{name: "masks fail", prefix: "coi-abc12345-", masks: true, patchFail: true, wantHide: true},
			{name: "no masks", prefix: "coi-abc12345-", wantStart: true},
			{name: "not coi", prefix: "web-", masks: true, wantStart: true},
		} {
			slot++ // the config cache is per name
			name := fmt.Sprintf("%s%d", tt.prefix, slot)
			t.Run(strings.Join(args, " ")+"/"+tt.name, func(t *testing.T) {
				setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
				stubPolicyIntact(t, true, true)
				yaml, cases := "config: {}\ndevices: {}\n", ""
				if tt.masks {
					yaml = maskedContainerYAML(maskedWorkspace(t))
				}
				if tt.patchFail {
					cases = `  *"-X PATCH"*) echo "Error: no space" >&2; exit 1 ;;
`
				}
				logPath := fakeIncusCases(t, name, yaml, "FROZEN", cases)
				var err error
				captureOutput(t, &os.Stderr, func() {
					if args[0] == "unfreeze" { // the command refuses names outside coi's
						err = app.unfreezeContainer(freezeTestCmd(t), name)
					} else {
						err = executeArgs(t, append(slices.Clone(args), name)...)
					}
				})
				if (err == nil) != tt.wantStart {
					t.Errorf("err = %v, want success = %v", err, tt.wantStart)
				}
				if err != nil && !strings.Contains(err.Error(), "stays frozen, its secret_paths files could not be hidden") {
					t.Errorf("err = %v", err)
				}
				b, _ := os.ReadFile(logPath)
				hide, start := strings.Index(string(b), "-X PATCH"), strings.Index(string(b), " start "+name)
				if (hide >= 0) != tt.wantHide || (start >= 0) != tt.wantStart || start >= 0 && hide > start {
					t.Errorf("hide at %d, start at %d in the calls:\n%s", hide, start, b)
				}
			})
		}
	}
}

// Whatever freezes or resumes a container waits for a freeze that lasts only
// for a moment.
func TestFreezeAndResume_WaitForTheFreezeLock(t *testing.T) {
	const name = "coi-abc12345-5"
	for cmd, status := range map[string]string{"freeze": "RUNNING", "unfreeze": "FROZEN", "container start": "FROZEN"} {
		t.Run(cmd, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			stubPolicyIntact(t, true, true)
			logPath := fakeIncusCases(t, name, "config: {}\ndevices: {}\n", status, "")
			release := container.LockFreeze(t.Context(), name)
			done := make(chan error, 1)
			captureOutput(t, &os.Stderr, func() {
				go func() { done <- executeArgs(t, append(strings.Fields(cmd), name)...) }()
				select {
				case err := <-done:
					t.Errorf("returned %v while the lock was held", err)
				case <-time.After(200 * time.Millisecond):
				}
				b, _ := os.ReadFile(logPath)
				if strings.Contains(string(b), " start "+name) || strings.Contains(string(b), "pause "+name) {
					t.Errorf("calls while the lock was held:\n%s", b)
				}
				release()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
		})
	}
}

// wantFreezeLockFree checks that nothing holds the container's freeze lock.
func wantFreezeLockFree(t *testing.T, name string) {
	t.Helper()
	probe, err := flock.TryLock(filepath.Join(os.Getenv("HOME"), ".coi", "run", name+".freeze.lock"))
	if err != nil {
		t.Errorf("the freeze lock is held: %v", err)
		return
	}
	_ = probe.Close()
}

// The container runs while coi container start sets up its network, so the
// freeze lock is free then.
func TestContainerStart_ReleasesTheFreezeLock(t *testing.T) {
	const name = "coi-abc12345-3"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	fakeIncusCases(t, name, "config: {}\ndevices: {}\n", "STOPPED", "")
	prev := ensureContainerAddress
	t.Cleanup(func() { ensureContainerAddress = prev })
	waited := false
	ensureContainerAddress = func(context.Context, string, session.AddressWaitOptions) error {
		waited = true
		wantFreezeLockFree(t, name)
		return nil
	}
	if err := executeArgs(t, "container", "start", name); err != nil || !waited {
		t.Errorf("err = %v, address wait ran = %v", err, waited)
	}
}

// frozenWithReason is the config of a container that both coi unfreeze and coi
// container start resume.
const frozenWithReason = "config:\n  user.coi.state_reason: monitor:x\ndevices:\n  eth0:\n    type: nic\n    network: incusbr0\n" +
	"    security.ipv4_filtering: \"true\"\n    security.mac_filtering: \"true\"\n    security.port_isolation: \"true\"\n"

// The container runs while its network policy is rebuilt, so the freeze lock
// is free then. A failed rebuild takes it again to refreeze the container,
// which keeps its reason.
func TestResume_FreezeLockDuringARebuild(t *testing.T) {
	for cmd, name := range map[string]string{"unfreeze": "coi-abc12345-41", "container start": "coi-abc12345-42"} {
		t.Run(cmd, func(t *testing.T) { testFreezeLockDuringARebuild(t, cmd, name) })
	}
}

// testFreezeLockDuringARebuild is TestResume_FreezeLockDuringARebuild for one
// command.
func testFreezeLockDuringARebuild(t *testing.T, cmd, name string) {
	t.Helper()
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, frozenWithReason, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	stubPolicyIntact(t, false, true)
	stubNftUsable(t, true)
	prevPre, prevApply := preStartIsolation, applyStartedIsolation
	t.Cleanup(func() { preStartIsolation, applyStartedIsolation = prevPre, prevApply })
	preStartIsolation = func(*App, *cobra.Command, string, *config.Config, bool) error { return nil }
	released := make(chan string, 1)
	applyStartedIsolation = func(*cobra.Command, string, *config.Config) error {
		wantFreezeLockFree(t, name)
		release := container.LockFreeze(context.Background(), name)
		go func() {
			time.Sleep(100 * time.Millisecond)
			b, _ := os.ReadFile(logPath)
			released <- string(b)
			release()
		}()
		return errors.New("setup failed")
	}
	if err := executeArgs(t, append(strings.Fields(cmd), name)...); err == nil || !strings.Contains(err.Error(), "container left frozen") {
		t.Errorf("err = %v, want the left-frozen error", err)
	}
	if calls := <-released; strings.Contains(calls, "pause "+name) {
		t.Errorf("refrozen without the lock:\n%s", calls)
	}
	wantFreezeLockFree(t, name) // released again
	b, _ := os.ReadFile(logPath)
	unset, pause, set := strings.Index(string(b), "config unset "+name), strings.Index(string(b), "pause "+name), strings.Index(string(b), "config set "+name+" user.coi.state_reason=monitor:x")
	if unset < 0 || pause < unset || set < pause {
		t.Errorf("want the reason cleared at %d, a freeze at %d and the reason set at %d, in this order:\n%s", unset, pause, set, b)
	}
}

// Someone freezes the container while its network policy is rebuilt: their
// reason stays when the rebuild succeeds.
func TestResume_KeepsTheReasonOfALaterFreeze(t *testing.T) {
	for cmd, name := range map[string]string{"unfreeze": "coi-abc12345-43", "container start": "coi-abc12345-44"} {
		t.Run(cmd, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
			logPath := fakeIncusCases(t, name, frozenWithReason, "FROZEN", "")
			writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
			stubPolicyIntact(t, false, true)
			stubNftUsable(t, true)
			prevPre, prevApply := preStartIsolation, applyStartedIsolation
			t.Cleanup(func() { preStartIsolation, applyStartedIsolation = prevPre, prevApply })
			preStartIsolation = func(*App, *cobra.Command, string, *config.Config, bool) error { return nil }
			applyStartedIsolation = func(*cobra.Command, string, *config.Config) error {
				return container.SetStateReason(t.Context(), name, container.StateReasonUser)
			}
			if err := executeArgs(t, append(strings.Fields(cmd), name)...); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(logPath)
			if set := strings.Index(string(b), "config set "+name); set < 0 || strings.LastIndex(string(b), "config unset "+name) > set {
				t.Errorf("want no reason cleared after the later freeze:\n%s", b)
			}
		})
	}
}

// A resume without masks to set reads the container's config once.
func TestUnfreeze_ReadsTheConfigOnce(t *testing.T) {
	const name = "coi-abc12345-2"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
	stubPolicyIntact(t, true, true)
	logPath := fakeIncusCases(t, name, reasonConfig, "FROZEN", "")
	if err := executeArgs(t, "unfreeze", name); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	calls := string(b)
	if n := strings.Count(calls, "config show ") + strings.Count(calls, "config get "); n != 1 {
		t.Errorf("%d config reads, want 1:\n%s", n, calls)
	}
	if start := callIndex(calls, "start "+name); start < 0 || callIndex(calls, "config unset "+name+" user.coi.state_reason") < start {
		t.Errorf("want the reason cleared after the resume:\n%s", calls)
	}
}

func TestListOutput_SecretsRehidden(t *testing.T) {
	containers := []ContainerInfo{{Name: "coi-aaaaaaaa-1", Status: "Running", SecretsRehiddenAt: "2026-12-28T03:00:00Z"}, {Name: "coi-bbbbbbbb-1", Status: "Running"}}
	text := captureOutput(t, &os.Stdout, func() {
		if err := outputText(containers, nil, nil, nil, ""); err != nil {
			t.Error(err)
		}
	})
	if strings.Count(text, "Secrets:") != 1 || !strings.Contains(text, "    Secrets: a replaced secret_paths file was hidden again (2026-12-28T03:00:00Z); it may have been readable for a moment\n") {
		t.Errorf("text = %q, want one Secrets line", text)
	}
	out := captureOutput(t, &os.Stdout, func() {
		if err := outputJSON(containers, nil, nil, nil); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, `"secrets_rehidden_at": "2026-12-28T03:00:00Z"`) {
		t.Errorf("json = %s", out)
	}
}

func TestSecretsExposedMessage(t *testing.T) {
	err := errors.New("no space")
	if got := secretsExposedMessage("c1", err, true); !strings.Contains(got, "Container c1 is FROZEN") || !strings.Contains(got, "(no space)") || !strings.HasSuffix(got, "To set it and resume: coi unfreeze c1") {
		t.Errorf("frozen message = %q", got)
	}
	if got := secretsExposedMessage("c1", err, false); !strings.Contains(got, "it can read the file") || !strings.HasSuffix(got, "coi shutdown c1") {
		t.Errorf("not frozen message = %q", got)
	}
	if got := secretsExposedMessage("c1", fmt.Errorf("%w: x", session.ErrStopPending), true); !strings.HasSuffix(got, "coi container stop --force c1") {
		t.Errorf("pending stop message = %q", got)
	}
}

// A failure also goes to the terminal that started the session.
func TestStartSecretMaskWatch_FailureReachesTheTerminal(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals: %v", err)
	}
	defer ptmx.Close()
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "tty-masks", maskedContainerYAML(maskedWorkspace(t)), "FROZEN", `  *"-X PATCH"*) exit 1 ;;
`)
	logged := make(chan string, 20)
	stop := startSecretMaskWatch(t.Context(), "tty-masks", secretMaskState{Terminal: fmt.Sprintf("/dev/pts/%d", n)}, func(m string) { logged <- m })
	defer stop()
	buf := make([]byte, 4096)
	got := ""
	for !strings.Contains(got, "coi unfreeze tty-masks ***") {
		k, err := ptmx.Read(buf)
		if err != nil {
			t.Fatalf("terminal shows %q: %v", got, err)
		}
		got += string(buf[:k])
	}
	if !strings.Contains(got, "*** SECURITY: Container tty-masks is FROZEN") {
		t.Errorf("terminal shows %q, want the security banner", got)
	}
	if m := <-logged; !strings.Contains(m, "Container tty-masks is FROZEN") {
		t.Errorf("log = %q", m)
	}
}

func TestIsTerminalPath(t *testing.T) {
	for path, want := range map[string]bool{"/dev/pts/3": true, "/dev/tty1": true, "/dev/null": false, "": false, "/home/u/log": false, "pipe:[1]": false} {
		if got := isTerminalPath(path); got != want {
			t.Errorf("isTerminalPath(%q) = %v, want %v", path, got, want)
		}
	}
}
