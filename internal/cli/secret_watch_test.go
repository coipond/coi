package cli

import (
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
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/session"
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
	data, err := json.Marshal(supervisorState{ContainerName: name, MasksOnly: true, SecretMasks: &secretMaskState{}})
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

// A container frozen because a file could not be hidden is resumed only once
// the file is hidden, by coi unfreeze and by coi container start.
func TestResume_HidesSecretsFirst(t *testing.T) {
	slot := 10
	for _, args := range [][]string{{"unfreeze"}, {"container", "start"}} {
		for _, tt := range []struct {
			reason    string
			patchFail bool
			wantHide  bool
			wantStart bool
		}{
			{reason: "secret_paths", wantHide: true, wantStart: true},
			{reason: "secret_paths", patchFail: true, wantHide: true},
			{reason: "user", wantStart: true},
		} {
			slot++ // the config cache is per name
			name := fmt.Sprintf("coi-abc12345-%d", slot)
			t.Run(fmt.Sprintf("%s/%s/fails=%v", strings.Join(args, " "), tt.reason, tt.patchFail), func(t *testing.T) {
				setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
				cases := `  *"config get ` + name + ` user.coi.state_reason") echo ` + tt.reason + ` ;;
`
				if tt.patchFail {
					cases += `  *"-X PATCH"*) echo "Error: no space" >&2; exit 1 ;;
`
				}
				logPath := fakeIncusCases(t, name, maskedContainerYAML(maskedWorkspace(t)), "FROZEN", cases)
				var err error
				captureOutput(t, &os.Stderr, func() { err = executeArgs(t, append(slices.Clone(args), name)...) })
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

// Freezing and unfreezing wait for a freeze that lasts only for a moment.
func TestFreezeAndUnfreeze_WaitForTheFreezeLock(t *testing.T) {
	const name = "coi-abc12345-5"
	for cmd, status := range map[string]string{"freeze": "RUNNING", "unfreeze": "FROZEN"} {
		t.Run(cmd, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			logPath := fakeIncusCases(t, name, "config: {}\ndevices: {}\n", status, "")
			release := container.LockFreeze(t.Context(), name)
			fn := map[string]func() error{
				"freeze":   func() error { return freezeContainer(freezeTestCmd(t), name) },
				"unfreeze": func() error { return unfreezeContainer(name) },
			}[cmd]
			done := make(chan error, 1)
			captureOutput(t, &os.Stderr, func() {
				go func() { done <- fn() }()
				select {
				case err := <-done:
					t.Errorf("returned %v while the lock was held", err)
				case <-time.After(100 * time.Millisecond):
				}
				if b, _ := os.ReadFile(logPath); len(b) != 0 {
					t.Errorf("calls while the lock was held: %s", b)
				}
				release()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
		})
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
	if got := secretsExposedMessage("c1", err, true); !strings.Contains(got, "Container c1 is FROZEN") || !strings.Contains(got, "(no space)") || !strings.HasSuffix(got, "coi unfreeze c1") {
		t.Errorf("frozen message = %q", got)
	}
	if got := secretsExposedMessage("c1", err, false); !strings.Contains(got, "it can read the file") || !strings.HasSuffix(got, "coi shutdown c1") {
		t.Errorf("not frozen message = %q", got)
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
