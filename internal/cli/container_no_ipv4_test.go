package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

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
