package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
)

// A started container that never gets an IPv4 address (renewal and restart
// included) exits 7 through every command's wrap, and a coi container whose
// isolation failed is stopped rather than left running unfiltered.

func noIPv4Seam(t *testing.T) {
	t.Helper()
	orig := ensureContainerAddress
	ensureContainerAddress = func(context.Context, string, session.AddressWaitOptions) error {
		return fmt.Errorf("container %s got no IPv4 address from DHCP after a lease renewal and one restart: %w",
			"x", container.ErrNoIPv4Address)
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
}

func TestContainerStart_NoIPv4Exits7(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	logPath := fakeIncusCases(t, "coi-abc12345-7", "config: {}\ndevices: {}\n", "RUNNING", "")
	noIPv4Seam(t)
	var err error
	captureOutput(t, &os.Stderr, func() { err = executeArgs(t, "container", "start", "coi-abc12345-7") })
	if got := ExitCodeFor(err); got != 7 {
		t.Fatalf("coi container start with no address = %v, exit code %d, want 7", err, got)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "stop coi-abc12345-7 --force") {
		t.Errorf("the unisolated container was not stopped:\n%s", b)
	}
}

func TestContainerLaunch_NoIPv4Exits7(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	fakeIncusCases(t, "coi-abc12345-7", "config: {}\ndevices: {}\n", "RUNNING", "")
	noIPv4Seam(t)
	var err error
	captureOutput(t, &os.Stderr, func() { err = executeArgs(t, "container", "launch", "coi-default", "coi-abc12345-7") })
	if got := ExitCodeFor(err); got != 7 {
		t.Fatalf("coi container launch with no address = %v, exit code %d, want 7", err, got)
	}
}

// `coi container start` may restart only a container it started from a
// stopped state: one already running belongs to someone else's session.
func TestContainerStart_MayRestartOnlyWhenStopped(t *testing.T) {
	orig := ensureContainerAddress
	var got bool
	var calls int
	ensureContainerAddress = func(_ context.Context, _ string, opts session.AddressWaitOptions) error {
		calls++
		got = opts.MayRestart
		return nil
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	for _, tc := range []struct{ status, want string }{{"RUNNING", "false"}, {"STOPPED", "true"}} {
		t.Run(tc.status, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			fakeIncusCases(t, "coi-abc12345-8", "config: {}\ndevices: {}\n", tc.status, "")
			calls, got = 0, false
			captureOutput(t, &os.Stderr, func() {
				if err := executeArgs(t, "container", "start", "coi-abc12345-8"); err != nil {
					t.Fatal(err)
				}
			})
			if calls != 1 {
				t.Fatalf("wait calls = %d, want 1", calls)
			}
			if fmt.Sprint(got) != tc.want {
				t.Errorf("MayRestart = %v, want %s for a %s container", got, tc.want, tc.status)
			}
		})
	}
}

// `coi container launch` started the container, so the wait may restart it.
func TestContainerLaunch_MayRestartWhenStarted(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	fakeIncusCases(t, "coi-abc12345-8", "config: {}\ndevices: {}\n", "RUNNING", "")
	orig := ensureContainerAddress
	var got session.AddressWaitOptions
	ensureContainerAddress = func(_ context.Context, _ string, opts session.AddressWaitOptions) error {
		got = opts
		return nil
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	captureOutput(t, &os.Stderr, func() {
		if err := executeArgs(t, "container", "launch", "coi-default", "coi-abc12345-8"); err != nil {
			t.Fatal(err)
		}
	})
	if !got.MayRestart {
		t.Error("MayRestart = false, want true for a container the launch started")
	}
}

// The run path's wait runs after wait-ready with MayRestart (run refuses a
// running container) and its failure exits 7.
func TestConfigureContainerRunPhase_NoIPv4Exits7(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeIncusCases(t, "run-noaddr", "config: {}\ndevices: {}\n", "RUNNING", "")
	orig := ensureContainerAddress
	var opts session.AddressWaitOptions
	ensureContainerAddress = func(_ context.Context, _ string, o session.AddressWaitOptions) error {
		opts = o
		return fmt.Errorf("container x got no IPv4 address from DHCP after a lease renewal and one restart: %w",
			container.ErrNoIPv4Address)
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: t.TempDir(), containerName: "run-noaddr", mgr: container.NewManager("run-noaddr")}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.configureContainerRunPhase(s).Run(context.Background()) })
	if got := ExitCodeFor(err); got != 7 {
		t.Fatalf("configure-container with no address = %v, exit code %d, want 7", err, got)
	}
	if !opts.MayRestart {
		t.Error("MayRestart = false, want true: run refuses a running container, so it started this one")
	}
}

// The shell path's wait failure exits 7 through the setup phase's wraps.
func TestSetupContainerPhase_NoIPv4Exits7(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	orig := setupSession
	setupSession = func(context.Context, session.SetupOptions) (*session.SetupResult, error) {
		return nil, fmt.Errorf("wait-address: %w", container.ErrNoIPv4Address)
	}
	t.Cleanup(func() { setupSession = orig })
	a := &App{cfg: config.GetDefaultConfig()}
	s := &shellState{sessionID: "sess-noaddr", sessionsDir: t.TempDir(), absWorkspace: ws}
	s.setupOpts.WorkspacePath = ws
	var err error
	captureOutput(t, &os.Stderr, func() {
		err = runPipelineWithSignals(context.Background(), &session.Pipeline{}, a.setupContainerPhase(s))
	})
	if got := ExitCodeFor(err); got != 7 {
		t.Fatalf("setup-container with no address = %v, exit code %d, want 7", err, got)
	}
}

// `coi container start`/`launch` must hand the wait a real Isolate: after
// the one restart the container sits on a new veth and the boot block has to
// be back on it before the second wait window. A nil or no-op Isolate would
// leave the restarted container running unfiltered.
func TestIsolateStartedContainer_WaitGetsBootBlock(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-10", "incusbr0")
	var got session.AddressWaitOptions
	orig := ensureContainerAddress
	ensureContainerAddress = func(_ context.Context, _ string, o session.AddressWaitOptions) error {
		got = o
		return fmt.Errorf("container x got no IPv4 address from DHCP after a lease renewal and one restart: %w",
			container.ErrNoIPv4Address)
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	err := restrictedApp().isolateStartedContainer(cmd, "coi-br-10", true)
	if got := ExitCodeFor(err); got != 7 {
		t.Fatalf("no-address start = %v, exit code %d, want 7", err, got)
	}
	if got.Isolate == nil {
		t.Fatal("start/launch passed Isolate: nil: a restarted container would run with no boot block")
	}
	// The pre-wait boot block and the failure cleanup already ran; what
	// follows must come from the wait's callback alone.
	if err := os.Truncate(sudoLog, 0); err != nil {
		t.Fatal(err)
	}
	if err := got.Isolate(); err != nil {
		t.Fatalf("the wait's Isolate failed: %v", err)
	}
	data, _ := os.ReadFile(sudoLog)
	if !strings.Contains(string(data), "coi-boot-coi-br-10") {
		t.Errorf("the wait's Isolate applied no boot block; sudo calls:\n%s", data)
	}
}

// The run path must hand the wait the same real Isolate.
func TestConfigureContainerRunPhase_WaitGetsBootBlock(t *testing.T) {
	// fakeBridgeHost brings the logging sudo; fakeIncusCases goes on PATH
	// after it, so its incus answers win for the run phase. The boot block
	// needs the container's host veth; answer the volatile lookup with "lo",
	// which exists on the host.
	sudoLog := fakeBridgeHost(t, "run-boot", "incusbr0")
	cases := `  *"config get run-boot volatile.eth0.host_name"*) echo lo ;;
`
	fakeIncusCases(t, "run-boot", "config: {}\ndevices: {}\n", "RUNNING", cases)
	var opts session.AddressWaitOptions
	orig := ensureContainerAddress
	ensureContainerAddress = func(_ context.Context, _ string, o session.AddressWaitOptions) error {
		opts = o
		return fmt.Errorf("container x got no IPv4 address from DHCP after a lease renewal and one restart: %w",
			container.ErrNoIPv4Address)
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: t.TempDir(), containerName: "run-boot", mgr: container.NewManager("run-boot")}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.configureContainerRunPhase(s).Run(context.Background()) })
	if got := ExitCodeFor(err); got != 7 {
		t.Fatalf("configure-container with no address = %v, exit code %d, want 7", err, got)
	}
	if opts.Isolate == nil {
		t.Fatal("the run path passed Isolate: nil: a restarted container would run with no boot block")
	}
	// The run phase makes no host firewall call before the wait; what the
	// log holds from here on comes from the wait's callback alone.
	if err := os.WriteFile(sudoLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := opts.Isolate(); err != nil {
		t.Fatalf("the wait's Isolate failed: %v", err)
	}
	data, _ := os.ReadFile(sudoLog)
	if !strings.Contains(string(data), "coi-boot-run-boot") {
		t.Errorf("the wait's Isolate applied no boot block; sudo calls:\n%s", data)
	}
}

// A failed isolation stops the container it could not protect; one the
// failure already left stopped is not stopped again.
func TestStopUnisolated(t *testing.T) {
	t.Run("running", func(t *testing.T) {
		fakeBridgeHost(t, "coi-abc12345-b", "incusbr0")
		logPath := fakeIncusCases(t, "coi-abc12345-b", "config: {}\ndevices: {}\n", "RUNNING", "")
		err := stopUnisolated("coi-abc12345-b", errors.New("isolation failed"))
		if err == nil || !strings.Contains(err.Error(), "container stopped") || !strings.Contains(err.Error(), "isolation failed") {
			t.Errorf("err = %v, want the cause wrapped under a container-stopped message", err)
		}
		b, _ := os.ReadFile(logPath)
		if !strings.Contains(string(b), "stop coi-abc12345-b --force") {
			t.Errorf("the running container was not stopped:\n%s", b)
		}
	})
	t.Run("already stopped", func(t *testing.T) {
		fakeBridgeHost(t, "coi-abc12345-c", "incusbr0")
		logPath := fakeIncusCases(t, "coi-abc12345-c", "config: {}\ndevices: {}\n", "STOPPED", "")
		err := stopUnisolated("coi-abc12345-c", errors.New("isolation failed"))
		if err == nil || !strings.Contains(err.Error(), "container stopped") {
			t.Errorf("err = %v", err)
		}
		b, _ := os.ReadFile(logPath)
		if strings.Contains(string(b), "stop coi-abc12345-c") {
			t.Errorf("an already stopped container was stopped again:\n%s", b)
		}
	})
}

// stop() must run right after the wait, not when isolateStartedContainer
// returns: a NotifyContext still installed while the network setup runs
// swallows the next Ctrl+C with nobody watching it. The sudo wrapper blocks
// the setup's first sudo call until the test releases it, so the test can
// inspect the ctx the wait was given while the setup is mid-flight: it must
// already be cancelled, which only stop() does.
func TestIsolateStartedContainer_SignalHandlerReleasedBeforeSetup(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-sig-1", "incusbr0")
	dir := t.TempDir()
	waited := filepath.Join(dir, "waited")
	inSetup := filepath.Join(dir, "in-setup")
	release := filepath.Join(dir, "go")
	wrapper := filepath.Join(dir, "bin")
	if err := os.Mkdir(wrapper, 0o700); err != nil {
		t.Fatal(err)
	}
	sudoScript := `#!/bin/sh
if [ -f ` + waited + ` ]; then
  touch ` + inSetup + `
  i=0
  while [ ! -f ` + release + ` ] && [ $i -lt 2000 ]; do sleep 0.005; i=$((i+1)); done
fi
exec ` + filepath.Join(filepath.Dir(sudoLog), "sudo") + ` "$@"
`
	if err := os.WriteFile(filepath.Join(wrapper, "sudo"), []byte(sudoScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", wrapper+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Always release a blocked sudo, even when an assert below fails.
	t.Cleanup(func() { os.WriteFile(release, nil, 0o600) })

	gotCtx := make(chan context.Context, 1)
	orig := ensureContainerAddress
	ensureContainerAddress = func(ctx context.Context, _ string, _ session.AddressWaitOptions) error {
		gotCtx <- ctx
		if err := os.WriteFile(waited, nil, 0o600); err != nil {
			t.Errorf("creating the waited marker: %v", err)
		}
		return nil
	}
	t.Cleanup(func() { ensureContainerAddress = orig })

	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	done := make(chan error, 1)
	go func() { done <- restrictedApp().isolateStartedContainer(cmd, "coi-sig-1", true) }()

	var waitCtx context.Context
	select {
	case waitCtx = <-gotCtx:
	case err := <-done:
		t.Fatalf("isolateStartedContainer returned before the wait ran: %v", err)
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	deadline := time.Now().Add(10 * time.Second)
	for !exists(inSetup) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !exists(inSetup) {
		t.Fatal("the network setup never reached a sudo call")
	}
	if waitCtx.Err() == nil {
		t.Error("the wait's signal ctx was still live while the network setup ran: stop() had not run yet")
	}
	os.WriteFile(release, nil, 0o600)
	if err := <-done; err != nil {
		t.Fatalf("isolateStartedContainer: %v", err)
	}
}

// A Ctrl+C that lands while the wait is finishing must not be lost: the wait
// can return nil (the lease arrived at the same moment), but the cancelled
// signal ctx is read before stop() unwinds it, so the command aborts instead
// of running the network setup of an interrupted launch.
func TestIsolateStartedContainer_SignalDuringWaitIsNotLost(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-sig-2", "incusbr0")
	orig := ensureContainerAddress
	ensureContainerAddress = func(ctx context.Context, _ string, _ session.AddressWaitOptions) error {
		if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
			t.Errorf("sending SIGINT: %v", err)
		}
		<-ctx.Done()
		// Only the network setup may log to sudo after this point.
		if err := os.Truncate(sudoLog, 0); err != nil {
			t.Errorf("truncating the sudo log: %v", err)
		}
		return nil
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	err := restrictedApp().isolateStartedContainer(cmd, "coi-sig-2", true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if b, _ := os.ReadFile(sudoLog); len(b) != 0 {
		t.Errorf("the network setup ran after the interrupted wait:\n%s", b)
	}
}

// The run path copies the credentials before the address wait, so a
// slow-but-healthy DHCP overlaps with them. A restart clears /tmp and /run,
// where a credential may live, so the wait's Isolate callback marks the
// restart and the phase copies them again — only then. runCredPhase runs the
// phase with one [[credentials]] entry under /run and a fake wait; cases
// adds fake-incus case lines tried first; duringWait runs in the wait's
// place and sees the fake incus log, the wait options and the phase error.
func runCredPhase(t *testing.T, cases string, duringWait func(logPath string, opts session.AddressWaitOptions)) (string, error) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	logPath := fakeIncusCases(t, "run-cred", "config: {}\ndevices: {}\n", "RUNNING", cases)
	hostFile := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(hostFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := ensureContainerAddress
	ensureContainerAddress = func(_ context.Context, _ string, opts session.AddressWaitOptions) error {
		duringWait(logPath, opts)
		return nil
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{
		absWorkspace:  t.TempDir(),
		containerName: "run-cred",
		mgr:           container.NewManager("run-cred"),
		credentialConfig: &session.CredentialConfig{Entries: []session.CredentialEntry{
			{HostPath: hostFile, ContainerPath: "/run/coi-cred"},
		}},
	}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.configureContainerRunPhase(s).Run(context.Background()) })
	return logPath, err
}

// credPushCount counts the fake incus log's pushes of the /run/coi-cred file.
func credPushCount(logPath string) int {
	b, _ := os.ReadFile(logPath)
	var n int
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "file push") && strings.Contains(line, "/run/coi-cred") {
			n++
		}
	}
	return n
}

// A healthy wait (no restart) must find the credentials already copied: the
// Docker step and the credential push run before the wait so a slow DHCP
// overlaps with them, and nothing is copied twice.
func TestConfigureContainerRunPhase_CredentialsOverlapWait(t *testing.T) {
	logPath, err := runCredPhase(t, "", func(lp string, _ session.AddressWaitOptions) {
		b, _ := os.ReadFile(lp)
		log := string(b)
		if !strings.Contains(log, "daemon.json") {
			t.Errorf("the Docker step did not run before the wait (a slow DHCP must overlap with it):\n%s", log)
		}
		if !strings.Contains(log, "/run/coi-cred") {
			t.Errorf("the credential was not copied before the wait (a slow DHCP must overlap with it):\n%s", log)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := credPushCount(logPath); n != 1 {
		b, _ := os.ReadFile(logPath)
		t.Errorf("without a restart the credential was pushed %d times, want 1:\n%s", n, b)
	}
}

// The wait's Isolate runs only after the one restart, so its callback marks
// it and the copy is repeated once the wait returns: the restart cleared
// /run. Not during the wait itself, and not when no restart happened.
func TestConfigureContainerRunPhase_CredentialsRecopiedAfterRestart(t *testing.T) {
	logPath, err := runCredPhase(t, "", func(lp string, opts session.AddressWaitOptions) {
		if err := opts.Isolate(); err != nil {
			t.Errorf("Isolate: %v", err)
		}
		if n := credPushCount(lp); n != 1 {
			t.Errorf("the credential was pushed %d times during the wait, want 1 (the re-copy belongs after it)", n)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := credPushCount(logPath); n != 2 {
		b, _ := os.ReadFile(logPath)
		t.Errorf("after a restart the credential was pushed %d times, want 2:\n%s", n, b)
	}
}

// The re-copy after a restart must fail the launch like the first copy: a
// command that runs without a credential it asked for is worse than one that
// stops. Only a failed directory exec makes SetupCredentials return an error;
// a failed file push does not, so the fake fails the exec whose script comes
// on stdin (`bash -s`), gated on a flag the test creates during the wait: the
// first copy passes, only the re-copy fails.
func TestConfigureContainerRunPhase_RecopyErrorFailsLaunch(t *testing.T) {
	flag := filepath.Join(t.TempDir(), "recopy-fails")
	cases := fmt.Sprintf(`*"exec run-cred"*"bash -s"*) [ -f %s ] && exit 1 ;;`, flag)
	logPath, err := runCredPhase(t, cases, func(lp string, opts session.AddressWaitOptions) {
		if err := opts.Isolate(); err != nil {
			t.Errorf("Isolate: %v", err)
		}
		if err := os.WriteFile(flag, nil, 0o600); err != nil {
			t.Error(err)
		}
	})
	if err == nil || !strings.Contains(err.Error(), "failed to set up credentials") {
		t.Fatalf("err = %v, want it to contain \"failed to set up credentials\"", err)
	}
	if n := credPushCount(logPath); n != 1 {
		b, _ := os.ReadFile(logPath)
		t.Errorf("the failed re-copy pushed the credential %d times, want 1 (only the first copy pushed):\n%s", n, b)
	}
}

// A persistent container the run teardown could not stop keeps its isolation:
// the failed stop may have left it running.
func TestEndRunContainer_StopFailureKeepsIsolation(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "run-sf", "incusbr0")
	fakeIncusCases(t, "run-sf", "config: {}\ndevices: {}\n", "RUNNING",
		`  *" stop "* ) echo "Error: stop failed" >&2; exit 1 ;;
`)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg, persistent: true}
	captureOutput(t, &os.Stderr, func() {
		a.endRunContainer(container.NewManager("run-sf"), "run-sf", true)
	})
	b, _ := os.ReadFile(sudoLog)
	if strings.Contains(string(b), "nft delete chain") {
		t.Errorf("the boot isolation was lifted after a failed stop; sudo calls:\n%s", b)
	}
}

// An ephemeral container the run teardown could not delete keeps its
// isolation: the failed delete may have left it running.
func TestEndRunContainer_DeleteFailureKeepsIsolation(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "run-df", "incusbr0")
	fakeIncusCases(t, "run-df", "config: {}\ndevices: {}\n", "RUNNING",
		`  *" delete "* ) echo "Error: delete failed" >&2; exit 1 ;;
`)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	captureOutput(t, &os.Stderr, func() {
		a.endRunContainer(container.NewManager("run-df"), "run-df", true)
	})
	b, _ := os.ReadFile(sudoLog)
	if strings.Contains(string(b), "nft delete chain") {
		t.Errorf("the boot isolation was lifted after a failed delete; sudo calls:\n%s", b)
	}
}

// An ephemeral container that is already gone (an interrupted wait restart
// stops it, which makes Incus delete it) fails the delete and still gets its
// chains lifted.
func TestEndRunContainer_DeleteFailureAlreadyGoneLifts(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "run-ag", "incusbr0")
	fakeIncusCases(t, "run-ag", "config: {}\ndevices: {}\n", "",
		`  *" delete "* ) echo "Error: Instance not found" >&2; exit 1 ;;
`)
	a := &App{cfg: config.GetDefaultConfig()}
	captureOutput(t, &os.Stderr, func() {
		a.endRunContainer(container.NewManager("run-ag"), "run-ag", true)
	})
	b, _ := os.ReadFile(sudoLog)
	for _, want := range []string{
		"nft delete chain netdev coi coi-boot-run-ag",
		"nft delete chain bridge coi coi-iso-run-ag",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the deleted container left %q behind; sudo calls:\n%s", want, b)
		}
	}
}

// A stop that fails because the container stopped in the meantime still
// lifts: the teardown re-checks the state and Incus says stopped. The fake
// answers RUNNING once (the Running check), then STOPPED (the re-check).
func TestEndRunContainer_StopFailureAlreadyStoppedLifts(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "run-as", "incusbr0")
	flag := filepath.Join(t.TempDir(), "asked")
	cases := fmt.Sprintf(`  *"--columns=ns"*) if [ -f %[1]s ]; then echo run-as,STOPPED; else touch %[1]s; echo run-as,RUNNING; fi ;;
  *" stop "* ) echo "Error: The container is already stopped" >&2; exit 1 ;;
`, flag)
	fakeIncusCases(t, "run-as", "config: {}\ndevices: {}\n", "RUNNING", cases)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg, persistent: true}
	captureOutput(t, &os.Stderr, func() {
		a.endRunContainer(container.NewManager("run-as"), "run-as", true)
	})
	b, _ := os.ReadFile(sudoLog)
	if !strings.Contains(string(b), "nft delete chain netdev coi coi-boot-run-as") {
		t.Errorf("the already-stopped container kept its boot block; sudo calls:\n%s", b)
	}
}

// A persistent container that is already stopped — an interrupted wait
// restart stops it before unwinding — still gets its chains lifted, so a
// failed run leaves no stale chains.
func TestEndRunContainer_StoppedContainerLifts(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "run-st", "incusbr0")
	fakeIncusCases(t, "run-st", "config: {}\ndevices: {}\n", "STOPPED", "")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg, persistent: true}
	captureOutput(t, &os.Stderr, func() {
		a.endRunContainer(container.NewManager("run-st"), "run-st", true)
	})
	b, _ := os.ReadFile(sudoLog)
	for _, want := range []string{
		"nft delete chain netdev coi coi-boot-run-st",
		"nft delete chain bridge coi coi-iso-run-st",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the stopped container left %q behind; sudo calls:\n%s", want, b)
		}
	}
}

// A mark that cannot be read force-stops the container instead of deleting
// it; once the stop lands the boot isolation lifts like after any other
// stop, and nothing is deleted.
func TestEndRunContainer_UnreadableMarkStopLifts(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "run-um1", "incusbr0")
	logPath := fakeIncusCases(t, "run-um1", "config: {}\ndevices: {}\n", "RUNNING",
		`  *"config get "*) echo "Error: The incus daemon doesn't appear to be started (socket path: /x)" >&2; exit 1 ;;
`)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	captureOutput(t, &os.Stderr, func() {
		a.endRunContainer(container.NewManager("run-um1"), "run-um1", true)
	})
	c, _ := os.ReadFile(logPath)
	if !strings.Contains(string(c), "stop run-um1 --force") {
		t.Errorf("the unreadable-mark teardown did not force-stop the container; incus calls:\n%s", c)
	}
	if strings.Contains(string(c), "delete run-um1") {
		t.Errorf("the unreadable-mark teardown deleted the container; incus calls:\n%s", c)
	}
	b, _ := os.ReadFile(sudoLog)
	for _, want := range []string{
		"nft delete chain netdev coi coi-boot-run-um1",
		"nft delete chain bridge coi coi-iso-run-um1",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the stopped container left %q behind; sudo calls:\n%s", want, b)
		}
	}
}

// An unreadable mark whose stop failed leaves the container running: it
// keeps its isolation, like any other failed stop.
func TestEndRunContainer_UnreadableMarkStopFailureKeepsIsolation(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "run-um2", "incusbr0")
	fakeIncusCases(t, "run-um2", "config: {}\ndevices: {}\n", "RUNNING",
		`  *"config get "*) echo "Error: The incus daemon doesn't appear to be started (socket path: /x)" >&2; exit 1 ;;
  *" stop "* ) echo "Error: stop failed" >&2; exit 1 ;;
`)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	captureOutput(t, &os.Stderr, func() {
		a.endRunContainer(container.NewManager("run-um2"), "run-um2", true)
	})
	b, _ := os.ReadFile(sudoLog)
	if strings.Contains(string(b), "nft delete chain") {
		t.Errorf("the boot isolation was lifted after a failed stop on an unreadable mark; sudo calls:\n%s", b)
	}
}

// The stop branch obeys the same flag: a clean end of a persistent run stops
// the container and deletes no nft chain.
func TestEndRunContainer_CleanPersistentRunDoesNotLift(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "run-clean", "incusbr0")
	fakeIncusCases(t, "run-clean", "config: {}\ndevices: {}\n", "RUNNING", "")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg, persistent: true}
	captureOutput(t, &os.Stderr, func() {
		a.endRunContainer(container.NewManager("run-clean"), "run-clean", false)
	})
	b, _ := os.ReadFile(sudoLog)
	if strings.Contains(string(b), "nft delete chain") {
		t.Errorf("a clean persistent run end deleted nft chains; sudo calls:\n%s", b)
	}
}

// With nothing to lift, the run teardown asks Incus for the state once: a
// second query for a container that is already down (max_duration stopped it)
// or whose stop failed would be paid for an answer nobody uses.
func TestEndRunContainer_NothingToLiftQueriesStatusOnce(t *testing.T) {
	for _, tc := range []struct{ desc, name, status, cases string }{
		{"already down", "run-q1", "STOPPED", ""},
		{"stop failed", "run-q2", "RUNNING", `  *" stop "* ) echo "Error: stop failed" >&2; exit 1 ;;
`},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			sudoLog := fakeBridgeHost(t, tc.name, "incusbr0")
			logPath := fakeIncusCases(t, tc.name, "config: {}\ndevices: {}\n", tc.status, tc.cases)
			a := &App{cfg: config.GetDefaultConfig(), persistent: true}
			captureOutput(t, &os.Stderr, func() {
				a.endRunContainer(container.NewManager(tc.name), tc.name, false)
			})
			calls, _ := os.ReadFile(logPath)
			if n := strings.Count(string(calls), "--columns=ns"); n != 1 {
				t.Errorf("the teardown made %d status queries, want 1:\n%s", n, calls)
			}
			if b, _ := os.ReadFile(sudoLog); strings.Contains(string(b), "nft delete chain") {
				t.Errorf("the teardown deleted nft chains with nothing to lift; sudo calls:\n%s", b)
			}
		})
	}
}

// apply-network marks the run state so the launch teardown knows the chains
// are now owned by the network teardown: once it succeeds, the teardown must
// not lift.
func TestApplyNetworkRunPhase_MarksNetworkApplied(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeBridgeHost(t, "run-net1", "incusbr0")
	fakeIncusCases(t, "run-net1", "config: {}\ndevices: {}\n", "RUNNING", "")
	off := false
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Network.BlockMetadataEndpoint = &off
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: t.TempDir(), containerName: "run-net1", mgr: container.NewManager("run-net1")}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.applyNetworkRunPhase(s).Run(context.Background()) })
	if err != nil {
		t.Fatalf("apply-network: %v", err)
	}
	if !s.networkApplied {
		t.Error("apply-network succeeded without marking networkApplied")
	}
}

// The launch phase's teardown lifts the boot isolation only when apply-network
// never ran: a launch that failed before apply-network must not leak the
// chains, while a clean run end has them owned by the network teardown and
// must not spend nft deletes to remove nothing.
func TestLaunchContainerRunPhase_TeardownLiftsOnlyBeforeApplyNetwork(t *testing.T) {
	for _, networkApplied := range []bool{false, true} {
		name := "launch failed before apply-network"
		if networkApplied {
			name = "clean run end"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			sudoLog := fakeBridgeHost(t, "run-lift1", "incusbr0")
			fakeIncusCases(t, "run-lift1", "config: {}\ndevices: {}\n", "", "")
			orig := startWithAddressRetry
			startWithAddressRetry = func(_ context.Context, name string, start func(string) error, _ func(string)) error {
				return start(name)
			}
			t.Cleanup(func() { startWithAddressRetry = orig })
			cfg := config.GetDefaultConfig()
			cfg.Network.Mode = config.NetworkModeOpen
			cfg.Security.DisableProtection = true
			cfg.Limits = config.LimitsConfig{}
			a := &App{cfg: cfg}
			s := &runState{absWorkspace: t.TempDir(), containerName: "run-lift1", img: "coi-default", slot: 1, networkApplied: networkApplied}
			var td session.Teardown
			var err error
			captureOutput(t, &os.Stderr, func() { td, err = a.launchContainerRunPhase(s).Run(context.Background()) })
			if err != nil {
				t.Fatalf("launch: %v", err)
			}
			captureOutput(t, &os.Stderr, func() { td() })
			b, _ := os.ReadFile(sudoLog)
			lifted := strings.Contains(string(b), "nft delete chain netdev coi coi-boot-run-lift1")
			if lifted == networkApplied {
				t.Errorf("boot isolation lifted = %v, want %v; sudo calls:\n%s", lifted, !networkApplied, b)
			}
		})
	}
}

// The run path's wait failure leaves the cleanup to the launch phase's
// teardown: the wait phase only returns the error — the container is still
// running and must keep its isolation — and endRunContainer lifts the boot
// isolation after it has deleted or stopped the container.
func TestConfigureContainerRunPhase_WaitFailureEndsInTeardown(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		name := "ephemeral"
		if persistent {
			name = "persistent"
		}
		t.Run(name, func(t *testing.T) {
			sudoLog := fakeBridgeHost(t, "run-boot", "incusbr0")
			fakeIncusCases(t, "run-boot", "config: {}\ndevices: {}\n", "RUNNING", "")
			orig := ensureContainerAddress
			ensureContainerAddress = func(context.Context, string, session.AddressWaitOptions) error {
				return fmt.Errorf("no IPv4 address: %w", container.ErrNoIPv4Address)
			}
			t.Cleanup(func() { ensureContainerAddress = orig })
			cfg := config.GetDefaultConfig()
			cfg.Network.Mode = config.NetworkModeRestricted
			cfg.Limits = config.LimitsConfig{}
			a := &App{cfg: cfg, persistent: persistent}
			s := &runState{absWorkspace: t.TempDir(), containerName: "run-boot", mgr: container.NewManager("run-boot")}
			var err error
			captureOutput(t, &os.Stderr, func() { _, err = a.configureContainerRunPhase(s).Run(context.Background()) })
			if !errors.Is(err, container.ErrNoIPv4Address) {
				t.Fatalf("err = %v, want the sentinel", err)
			}
			b, _ := os.ReadFile(sudoLog)
			if strings.Contains(string(b), "nft delete chain") {
				t.Errorf("the wait phase lifted the isolation of a running container; sudo calls:\n%s", b)
			}
			captureOutput(t, &os.Stderr, func() { a.endRunContainer(s.mgr, s.containerName, true) })
			b, _ = os.ReadFile(sudoLog)
			log := string(b)
			for _, want := range []string{
				"nft delete chain netdev coi coi-boot-run-boot",
				"nft delete chain bridge coi coi-iso-run-boot",
			} {
				if !strings.Contains(log, want) {
					t.Errorf("endRunContainer left %q behind; sudo calls:\n%s", want, log)
				}
			}
		})
	}
}
