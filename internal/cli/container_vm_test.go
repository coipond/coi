package cli

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/spf13/cobra"
)

// vmExpandedConfig is the `config show --expanded` of a VM: the VM key set
// (nesting overridden by nesting), the raw.idmap, and an eth0 with or without
// the anti-spoofing keys.
func vmExpandedConfig(nesting string, nicKeys bool) string {
	var b strings.Builder
	b.WriteString("config:\n")
	for k, v := range map[string]string{"security.nesting": nesting, "security.guestapi": "false", "security.agent.metrics": "false", container.RawIdmapKey: container.VMRawIdmap()} {
		b.WriteString("  " + k + ": " + strconv.Quote(v) + "\n")
	}
	b.WriteString("devices:\n  eth0:\n    type: nic\n    network: incusbr0\n")
	if nicKeys {
		b.WriteString("    security.ipv4_filtering: \"true\"\n    security.mac_filtering: \"true\"\n    security.port_isolation: \"true\"\n")
	}
	return b.String()
}

func vmApp(mode config.NetworkMode) *App {
	cfg := config.GetDefaultConfig()
	cfg.Container.Backend = "vm"
	cfg.Network.Mode = mode
	return &App{cfg: cfg}
}

// coi container start on a RUNNING or FROZEN VM is checked in every network
// mode, open included: NIC keys off or a widened VM key set is an error that
// names the problem and the remedy, never a warning; a hardened VM passes.
func TestContainerStart_RunningVMRefusedWithoutHardening(t *testing.T) {
	for i, tc := range []struct {
		name, status, nesting string
		nic                   bool
		wantErr               string
	}{
		{name: "open running, NIC keys off", status: "RUNNING", nesting: "false", wantErr: "no NIC anti-spoofing on eth0"},
		{name: "open frozen, NIC keys off", status: "FROZEN", nesting: "false", wantErr: "no NIC anti-spoofing on eth0"},
		{name: "open running, nesting widened", status: "RUNNING", nesting: "true", nic: true, wantErr: "security.nesting"},
		{name: "open running, hardened", status: "RUNNING", nesting: "false", nic: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh name per case: the instance config is cached per name.
			name := "coi-abc12345-" + strconv.Itoa(i+1)
			fakeIncusCases(t, name, vmExpandedConfig(tc.nesting, tc.nic), tc.status, "")
			a := vmApp(config.NetworkModeOpen)
			err := a.reconcileNICSecurityBeforeStart(name, true, false, nil)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("hardened VM refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "coi container stop "+name) {
				t.Fatalf("err = %v, want %q with the stop remedy", err, tc.wantErr)
			}
		})
	}
}

// A VM that `coi container launch` created is isolated whatever its name (the
// boot block goes in first, and its failure is an error), where a bare start
// of a container outside coi's naming scheme is left alone.
func TestIsolateStartedContainer_CreatedVMIsIsolatedWhateverItsName(t *testing.T) {
	t.Setenv("FAKE_INSTANCE_TYPE", "virtual-machine")
	setupProfilesHome(t, nil, "[container]\nbackend = \"vm\"\n[network]\nmode = \"restricted\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	logPath := fakeIncusCases(t, "plain-vm", vmExpandedConfig("false", true), "RUNNING", "")
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())

	if err := vmApp(config.NetworkModeRestricted).isolateStartedContainer(cmd, "plain-vm", false); err != nil {
		t.Fatalf("a bare start of a non-coi name must be left alone: %v", err)
	}
	if b, _ := os.ReadFile(logPath); len(b) != 0 {
		t.Fatalf("a non-coi name was touched:\n%s", b)
	}
	err := vmApp(config.NetworkModeRestricted).isolateStartedContainer(cmd, "plain-vm", true)
	if err == nil || !strings.Contains(err.Error(), "boot network block failed") {
		t.Fatalf("err = %v, want the boot block to be attempted (and fail without nft)", err)
	}
}

// A bare `coi top` leaves a VM out and names it; the entries of containers stay.
func TestWithoutVMs(t *testing.T) {
	in := []incusTopEntry{{Name: "coi-a-1"}, {Name: "coi-b-1", Type: container.IncusTypeVM}, {Name: "coi-c-1", Type: "container"}}
	var out []incusTopEntry
	stderr := captureOutput(t, &os.Stderr, func() { out = withoutVMs(in) })
	if len(out) != 2 || out[0].Name != "coi-a-1" || out[1].Name != "coi-c-1" {
		t.Errorf("kept = %+v", out)
	}
	if !strings.Contains(stderr, "does not support VMs") || !strings.Contains(stderr, "coi-b-1") || strings.Contains(stderr, "coi-a-1") {
		t.Errorf("stderr = %q", stderr)
	}
}

// `coi top <vm>` and `coi audit <vm> --follow` stop with an error that names
// the VM backend; `coi audit <vm>` (the host-side policy records) is not refused.
func TestTopAndAuditFollowRefuseAVM(t *testing.T) {
	t.Setenv("FAKE_INSTANCE_TYPE", "virtual-machine")
	setupProfilesHome(t, nil, "[container]\nbackend = \"vm\"\n")
	const name = "coi-abc12345-1"
	fakeIncusCases(t, name, vmExpandedConfig("false", true), "RUNNING", "")

	t.Cleanup(func() { auditFollow = false }) // package flag state outlives the command
	err := executeArgs(t, "audit", name)
	if err == nil || strings.Contains(err.Error(), "does not support VMs") {
		t.Errorf("coi audit (no --follow) must not be refused as a VM: err = %v", err)
	}
	err = executeArgs(t, "top", name)
	if err == nil || !strings.Contains(err.Error(), "coi top does not support VMs") || !strings.Contains(err.Error(), `backend = "vm"`) {
		t.Errorf("coi top: err = %v", err)
	}
	err = executeArgs(t, "audit", name, "--follow")
	if err == nil || !strings.Contains(err.Error(), "coi audit --follow does not support VMs") {
		t.Errorf("coi audit --follow: err = %v", err)
	}
}

// A VM gets its kind's ready window (300 s), a container 30 s; a configured
// ready_timeout wins for both.
func TestReadyWaitFor(t *testing.T) {
	a := vmApp(config.NetworkModeOpen)
	if got := a.readyWaitFor(true); got != 300 {
		t.Errorf("VM = %d, want 300", got)
	}
	if got := a.readyWaitFor(false); got != 30 {
		t.Errorf("container = %d, want 30", got)
	}
	a.cfg.Container.ReadyTimeout = 77
	if a.readyWaitFor(true) != 77 || a.readyWaitFor(false) != 77 {
		t.Error("a configured ready_timeout must win")
	}
}

// A watch loop calls withoutVMs every interval: the "not shown" line is printed
// once per set of skipped VMs.
func TestWithoutVMs_NotesOncePerSet(t *testing.T) {
	lastTopVMNote = ""
	t.Cleanup(func() { lastTopVMNote = "" })
	in := []incusTopEntry{{Name: "coi-b-1", Type: container.IncusTypeVM}}
	stderr := captureOutput(t, &os.Stderr, func() {
		for range 3 {
			withoutVMs(in)
		}
	})
	if n := strings.Count(stderr, "not shown"); n != 1 {
		t.Errorf("the note was printed %d times:\n%s", n, stderr)
	}
	in = append(in, incusTopEntry{Name: "coi-c-1", Type: container.IncusTypeVM})
	if stderr := captureOutput(t, &os.Stderr, func() { withoutVMs(in) }); !strings.Contains(stderr, "coi-c-1") {
		t.Errorf("a new VM must be noted:\n%s", stderr)
	}
}

// An unreadable instance kind is an error, never "a container".
func TestTopAndAuditFollow_UnreadableKindIsAnError(t *testing.T) {
	setupProfilesHome(t, nil, "[container]\nbackend = \"vm\"\n")
	const name = "coi-abc12345-9"
	fakeIncusCases(t, name, vmExpandedConfig("false", true), "RUNNING", `  *"query /1.0/instances/"*) exit 1 ;;
`)
	t.Cleanup(func() { auditFollow = false })
	for _, args := range [][]string{{"top", name}, {"audit", name, "--follow"}} {
		err := executeArgs(t, args...)
		if err == nil || !strings.Contains(err.Error(), "cannot tell whether "+name+" is a VM") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
}
