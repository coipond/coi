package cli

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// A frozen coi container starts only under its network policy: with no saved
// policy and rules that are not a complete coi policy, `coi container start`
// never starts it — it stays frozen and the error names the way out.
func TestContainerStart_FrozenNoSavedPolicyStaysFrozen(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicHardenedConfig, "FROZEN", "")
	stubPolicyIntact(t, false, true)

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "no saved network policy") {
		t.Errorf("err = %v, want the no-saved-policy refusal", err)
	}
	if err != nil && !strings.Contains(err.Error(), "coi container stop --force") {
		t.Errorf("err = %v, want the remedy naming the force stop first", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) >= 0 {
		t.Errorf("want the container never started; calls:\n%s", b)
	}
}

// A frozen container whose policy was torn down is rebuilt around the
// resume: the boot block goes in while the container is still frozen, and
// the full policy is the one its session saved, not the caller's config.
func TestContainerStart_FrozenRebuildsPolicyAroundResume(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicHardenedConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeAllowlist})
	stubPolicyIntact(t, false, true)
	stubNftUsable(t, true)
	var applyMode config.NetworkMode
	prevBoot, prevApply := applyBootIsolation, applyStartedIsolation
	applyBootIsolation = func(_ string, mode config.NetworkMode) error {
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString("boot block " + string(mode) + "\n")
		return err
	}
	applyStartedIsolation = func(_ *cobra.Command, _ string, cfg *config.Config) error {
		applyMode = cfg.Network.Mode
		return nil
	}
	t.Cleanup(func() { applyBootIsolation, applyStartedIsolation = prevBoot, prevApply })

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	boot, start := callIndex(log, "boot block allowlist"), callIndex(log, "start "+name)
	if boot < 0 || boot > start {
		t.Errorf("want the boot block installed before the resume; calls:\n%s", log)
	}
	if applyMode != config.NetworkModeAllowlist {
		t.Errorf("full policy used mode %q, want the saved %q", applyMode, config.NetworkModeAllowlist)
	}
}

// A frozen container whose policy nft cannot enforce is never started: it
// stays frozen with the same fix steps setup prints.
func TestContainerStart_FrozenUnenforceablePolicyStaysFrozen(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicHardenedConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	stubPolicyIntact(t, false, true)
	stubNftUsable(t, false)

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "passwordless sudo") {
		t.Errorf("err = %v, want the enforce error", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) >= 0 {
		t.Errorf("want the container never started; calls:\n%s", b)
	}
}

// An intact policy is the container's own — its mode, its hosts, its learned
// addresses — so start must not touch it: the resume is bare. The caller
// config cannot rebuild anything (use_sudo = false), so success proves the
// policy path was skipped. The address wait must not run either: its one
// restart would lose the processes the freeze kept.
func TestContainerStart_FrozenIntactPolicyBareResume(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicHardenedConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	stubPolicyIntact(t, true, true)
	waited := false
	prevWait := ensureContainerAddress
	ensureContainerAddress = func(_ context.Context, _ string, _ session.AddressWaitOptions) error {
		waited = true
		return nil
	}
	t.Cleanup(func() { ensureContainerAddress = prevWait })

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	if waited {
		t.Error("the frozen resume ran the address wait: its restart would lose the frozen processes")
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	if callIndex(log, "start "+name) < 0 {
		t.Errorf("want the container resumed; calls:\n%s", log)
	}
	if callIndex(log, "pause "+name) >= 0 {
		t.Errorf("want no pause; calls:\n%s", log)
	}
}

// A frozen container resumed by `coi container start` goes through the same
// ssh-agent device reconcile as any other start: with forwarding off the
// leftover device is dropped after the resume.
func TestContainerStart_FrozenResumeReconcilesAgentDevice(t *testing.T) {
	const name = "coi-abc12345-1"
	agentCfg := nicHardenedConfig + "  ssh-agent:\n    type: proxy\n    connect: unix:/tmp/old-agent.sock\n    listen: unix:/tmp/agent.sock\n"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, agentCfg, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	stubPolicyIntact(t, true, true)

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	start := callIndex(log, "start "+name)
	remove := callIndex(log, "config device remove "+name+" ssh-agent")
	if start < 0 || remove < start {
		t.Errorf("want the ssh-agent device dropped after the resume; calls:\n%s", log)
	}
}

// A frozen resume whose ssh-agent device already points at the relay keeps it
// without a probe: the resume did not boot the guest, so the listener in the
// container's /tmp survived. No exec, no device churn. The short HOME keeps
// the relay socket path under the Unix socket length limit.
func TestContainerStart_FrozenResumeKeepsAgentDevice(t *testing.T) {
	const name = "coi-abc12345-1"
	home, err := os.MkdirTemp("", "coiag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Chdir(t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	userCfg := "[network]\nmode = \"restricted\"\nuse_sudo = false\n[ssh]\nforward_agent = true\n"
	if err := os.WriteFile(filepath.Join(home, ".coi", "config.toml"), []byte(userCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	// A relay is already listening where the device connects and the host
	// agent is there: the start reuses both and touches no device.
	_, sockPath, _, _, err := agentRelayPaths(name, "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	relayLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer relayLn.Close()
	agentLn, err := net.Listen("unix", filepath.Join(t.TempDir(), "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer agentLn.Close()
	t.Setenv("SSH_AUTH_SOCK", agentLn.Addr().String())

	devCfg := nicHardenedConfig + "  ssh-agent:\n    type: proxy\n    connect: unix:" + sockPath +
		"\n    listen: unix:/tmp/ssh-agent.sock\n    bind: container\n    uid: \"1000\"\n    gid: \"1000\"\n    mode: \"0600\"\n"
	logPath := fakeIncusCases(t, name, devCfg, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	stubPolicyIntact(t, true, true)

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	if callIndex(log, "start "+name) < 0 {
		t.Fatalf("want the container resumed; calls:\n%s", log)
	}
	if strings.Contains(log, "exec") {
		t.Errorf("want no socket probe when the resumed device already matches; calls:\n%s", log)
	}
	if callIndex(log, "config device remove "+name+" ssh-agent") >= 0 {
		t.Errorf("want the matching device kept untouched; calls:\n%s", log)
	}
}

// A rebuild whose full policy fails after the resume puts the container back
// to frozen rather than leaving it running with only the boot block.
func TestContainerStart_FrozenRefreezesWhenFullPolicyFails(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicHardenedConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	stubPolicyIntact(t, false, true)
	stubNftUsable(t, true)
	prevPre, prevApply := preStartIsolation, applyStartedIsolation
	preStartIsolation = func(*App, *cobra.Command, string, *config.Config, bool) error { return nil }
	applyStartedIsolation = func(*cobra.Command, string, *config.Config) error { return errors.New("setup failed") }
	t.Cleanup(func() { preStartIsolation, applyStartedIsolation = prevPre, prevApply })

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "container left frozen") {
		t.Errorf("err = %v, want the left-frozen error", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	start, pause := callIndex(log, "start "+name), callIndex(log, "pause "+name)
	if start < 0 || pause < start {
		t.Errorf("want %s resumed then refrozen; calls:\n%s", name, log)
	}
}

// The policy gate is the frozen path only: only a frozen container can
// resume without a policy in place, so a stopped or running one never asks
// the intact-policy check.
func TestContainerStart_StoppedAndRunningSkipTheFrozenGate(t *testing.T) {
	for _, status := range []string{"STOPPED", "RUNNING"} {
		t.Run(status, func(t *testing.T) {
			const name = "coi-abc12345-1"
			setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			fakeIncusCases(t, name, nicBareConfig, status, "")
			asked := stubPolicyIntact(t, true, true)

			if err := executeArgs(t, "container", "start", name); err != nil {
				t.Fatalf("err = %v, want success", err)
			}
			if len(*asked) != 0 {
				t.Errorf("the %s path asked the intact-policy check: %v", status, *asked)
			}
		})
	}
}

// A coi container whose status cannot be read may be frozen, and `incus
// start` would resume it before any policy gate could run: the command
// refuses it before touching anything, whatever the caller's mode. A
// container outside coi's naming scheme has no saved policy to check, so
// the refusal does not apply to it.
func TestContainerStart_StatusUnreadableNeverStarts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wantErr bool
	}{
		{name: "coi-abc12345-1", wantErr: true},
		{name: "web-server", wantErr: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			logPath := fakeIncusCases(t, tc.name, nicHardenedConfig, "FROZEN", `  *"list "*"--columns=ns"*) exit 1 ;;
`)

			err := executeArgs(t, "container", "start", tc.name)
			if tc.wantErr && err == nil {
				t.Error("want the status-read refusal, got success")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("err = %v, want success", err)
			}
			b, _ := os.ReadFile(logPath)
			started := callIndex(string(b), "start "+tc.name) >= 0
			if started == tc.wantErr {
				t.Errorf("started = %v, want %v; calls:\n%s", started, !tc.wantErr, b)
			}
		})
	}
}

// A frozen start clears the freeze reason like any other start; a refused
// one keeps it: the container is still frozen for that reason.
func TestContainerStart_FrozenStateReason(t *testing.T) {
	const name = "coi-abc12345-45" // the config cache is per name
	reasonCfg := "config:\n  user.coi.state_reason: monitor:Reverse shell detected\n" +
		"  user.coi.state_reason_at: \"2026-11-28T03:00:00Z\"\n" +
		"devices:\n  eth0:\n    type: nic\n    network: incusbr0\n" +
		"    security.ipv4_filtering: \"true\"\n    security.mac_filtering: \"true\"\n    security.port_isolation: \"true\"\n"

	t.Run("resumed clears the reason", func(t *testing.T) {
		setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
		logPath := fakeIncusCases(t, name, reasonCfg, "FROZEN", "")
		writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
		stubPolicyIntact(t, true, true)

		if err := executeArgs(t, "container", "start", name); err != nil {
			t.Fatalf("err = %v, want success", err)
		}
		b, _ := os.ReadFile(logPath)
		log := string(b)
		start := callIndex(log, "start "+name)
		unset := callIndex(log, "config unset "+name+" user.coi.state_reason")
		unsetAt := callIndex(log, "config unset "+name+" user.coi.state_reason_at")
		if start < 0 || unset < start || unsetAt < start {
			t.Errorf("want both reason keys unset after the resume; calls:\n%s", log)
		}
	})

	t.Run("refused keeps the reason", func(t *testing.T) {
		setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
		logPath := fakeIncusCases(t, name, reasonCfg, "FROZEN", "")
		stubPolicyIntact(t, false, true)

		if err := executeArgs(t, "container", "start", name); err == nil {
			t.Fatal("want the no-saved-policy refusal, got success")
		}
		b, _ := os.ReadFile(logPath)
		if strings.Contains(string(b), "config unset "+name) {
			t.Errorf("want the freeze reason kept on a refused start; calls:\n%s", b)
		}
	})
}
