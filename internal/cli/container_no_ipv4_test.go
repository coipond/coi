package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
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

// fakeBootSudo puts a logging sudo and a no-op nft and iptables on PATH, so
// the boot block the wait's Isolate applies is visible in a log instead of
// the host's firewall. Returns the log path.
func fakeBootSudo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	sudoLog := filepath.Join(dir, "sudo.log")
	if err := os.WriteFile(sudoLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	scripts := map[string]string{
		"sudo":     "#!/bin/sh\necho \"$*\" >> " + sudoLog + "\nexit 0\n",
		"nft":      "#!/bin/sh\nexit 0\n",
		"iptables": "#!/bin/sh\necho 'iptables v1.8.10 (nf_tables)'\n",
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Earlier tests may have left the global sudo gate off; the boot block
	// needs it on. Restore what we found.
	prev := network.SudoEnabled()
	network.SetSudoAllowed(true)
	t.Cleanup(func() { network.SetSudoAllowed(prev) })
	return sudoLog
}

// The shell path must hand the wait a real Isolate: after the one restart the
// container sits on a new veth and the boot block has to be back on it before
// the second wait window. A nil or no-op Isolate would leave the restarted
// container running unfiltered.
func TestIsolateStartedContainer_WaitGetsBootBlock(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-10", "incusbr0")
	// The boot block needs the global sudo gate on; an earlier test may
	// have left it off. Restore what we found.
	prev := network.SudoEnabled()
	network.SetSudoAllowed(true)
	t.Cleanup(func() { network.SetSudoAllowed(prev) })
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
		t.Fatal("the shell path passed Isolate: nil: a restarted container would run with no boot block")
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
	t.Setenv("HOME", t.TempDir())
	// The boot block needs the container's host veth; answer the volatile
	// lookup with "lo", which exists on the host.
	cases := `  *"config get run-boot volatile.eth0.host_name"*) echo lo ;;
`
	fakeIncusCases(t, "run-boot", "config: {}\ndevices: {}\n", "RUNNING", cases)
	sudoLog := fakeBootSudo(t)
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
	if err := os.Truncate(sudoLog, 0); err != nil {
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
		logPath := fakeIncusCases(t, "coi-abc12345-b", "config: {}\ndevices: {}\n", "RUNNING", "")
		fakeBootSudo(t)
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
		logPath := fakeIncusCases(t, "coi-abc12345-c", "config: {}\ndevices: {}\n", "STOPPED", "")
		fakeBootSudo(t)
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
