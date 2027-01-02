package cli

import (
	"context"
	"encoding/json"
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
)

// savedPolicy reads back the saved policy of name (the supervisor state
// file), failing when it is missing or stale-shaped.
func savedPolicy(t *testing.T, name string) supervisorState {
	t.Helper()
	statePath, _, err := supervisorPaths(name)
	if err != nil {
		t.Fatal(err)
	}
	state, err := readSupervisorState(statePath)
	if err != nil {
		t.Fatalf("no saved policy for %s: %v", name, err)
	}
	return state
}

// writeStateFresh writes a raw supervisor state for name, fresh for the
// container's current start.
func writeStateFresh(t *testing.T, state supervisorState) {
	t.Helper()
	statePath, _, err := supervisorPaths(state.ContainerName)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	prev := containerStartedAt
	containerStartedAt = func(string) (time.Time, error) { return time.Now().Add(-time.Hour), nil }
	t.Cleanup(func() { containerStartedAt = prev })
}

// coi container start saves the policy it applied, so a later unfreeze can
// rebuild from it: the state file must carry the network section.
func TestContainerStart_SavesTheAppliedPolicy(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	fakeIncusCases(t, name, nicBareConfig, "STOPPED", "")

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	state := savedPolicy(t, name)
	if state.Network.Mode != config.NetworkModeOpen {
		t.Errorf("saved policy mode = %q, want open", state.Network.Mode)
	}
	if !state.PolicyOnly {
		t.Error("saved policy must be marked PolicyOnly (no supervisor runs from it)")
	}
}

// The policy is saved after the address wait, so it is newer than the
// container's last start: a policy saved before the wait would be older than
// the wait's one restart, and sessionSavedNetwork would then ignore it.
func TestContainerStart_SavesPolicyAfterAddressWait(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	fakeIncusCases(t, name, nicBareConfig, "STOPPED", "")
	early := false
	prev := ensureContainerAddress
	ensureContainerAddress = func(_ context.Context, n string, _ session.AddressWaitOptions) error {
		statePath, _, err := supervisorPaths(n)
		if err != nil {
			return err
		}
		_, err = os.Stat(statePath)
		early = err == nil
		return nil
	}
	t.Cleanup(func() { ensureContainerAddress = prev })

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	if early {
		t.Error("the policy was saved before the address wait: it would be older than the wait's restart")
	}
	savedPolicy(t, name)
}

// The coi run apply-network phase saves the policy it applied (the run's
// monitor can freeze the container before cleanup removes it).
func TestApplyNetworkRunPhase_SavesRunPolicy(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Network.BlockMetadataEndpoint = boolPtr(false)
	cfg.Network.UseSudo = boolPtr(false)
	fakeStoppedIncus(t, "coi-run1", "")

	a := &App{cfg: cfg}
	s := &runState{containerName: "coi-run1", mgr: container.NewManager("coi-run1")}
	if _, err := a.applyNetworkRunPhase(s).Run(context.Background()); err != nil {
		t.Fatalf("apply-network phase: %v", err)
	}
	state := savedPolicy(t, "coi-run1")
	if state.Network.Mode != config.NetworkModeOpen || !state.PolicyOnly {
		t.Errorf("saved policy = %+v, want open PolicyOnly", state.Network)
	}
}

// A coi shell session without a supervisor saves the policy it applied —
// the kept-after-failed-save unfreeze rebuilds from it.
func TestStartMonitoringPhase_SavesSessionPolicy(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeAllowlist

	a := &App{cfg: cfg}
	s := &shellState{
		absWorkspace: t.TempDir(),
		result:       &session.SetupResult{ContainerName: "coi-sh1", Logger: logger.NewDiscard(), SecurityAppliedAt: time.Now()},
	}
	teardown, err := a.startMonitoringPhase(s).Run(context.Background())
	if err != nil {
		t.Fatalf("start-monitoring phase: %v", err)
	}
	if teardown != nil {
		teardown()
	}
	state := savedPolicy(t, "coi-sh1")
	if state.Network.Mode != config.NetworkModeAllowlist || !state.PolicyOnly {
		t.Errorf("saved policy = %+v, want allowlist PolicyOnly", state.Network)
	}
}

// A policy file that cannot be written (full disk, unwritable ~/.coi/run)
// must not stop a container whose policy is applied: warn, start it.
func TestContainerStart_PolicySaveFailureWarnsAndStarts(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".coi", "run"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncusCases(t, name, nicBareConfig, "STOPPED", "")

	var startErr error
	warnings := captureOutput(t, &os.Stderr, func() {
		startErr = executeArgs(t, "container", "start", name)
	})
	if startErr != nil {
		t.Fatalf("err = %v, want the start to succeed with a warning", startErr)
	}
	if !strings.Contains(warnings, "could not save the container's network policy") {
		t.Errorf("want a warning naming the failed policy save; stderr:\n%s", warnings)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "stop "+name) {
		t.Errorf("the container must not be stopped over a policy-save failure; calls:\n%s", b)
	}
}

// A policy-only state must not change what coi monitor watches with: the
// [monitoring] section comes from a supervisor's state only, so the caller's
// current [monitoring] keeps applying for policy-only writes.
func TestMonitoredSessionConfig_PolicyOnlyKeepsCallerMonitoring(t *testing.T) {
	cfg := config.GetDefaultConfig()
	cfg.Monitoring.FileReadThresholdMB = 1
	a := &App{cfg: cfg}

	writeStateFresh(t, supervisorState{
		ContainerName: "c1",
		Network:       config.NetworkConfig{Mode: config.NetworkModeAllowlist},
		PolicyOnly:    true,
	})
	got, ok := a.sessionSavedNetwork("c1")
	if !ok {
		t.Fatal("fresh policy-only state not used")
	}
	if got.Network.Mode != config.NetworkModeAllowlist {
		t.Errorf("network = %q, want the saved allowlist", got.Network.Mode)
	}
	if got.Monitoring.FileReadThresholdMB != 1 {
		t.Errorf("monitoring threshold = %v, want the caller's 1", got.Monitoring.FileReadThresholdMB)
	}

	writeStateFresh(t, supervisorState{
		ContainerName: "c1",
		Network:       config.NetworkConfig{Mode: config.NetworkModeAllowlist},
		Monitoring:    config.MonitoringConfig{FileReadThresholdMB: 50},
	})
	got, ok = a.sessionSavedNetwork("c1")
	if !ok {
		t.Fatal("fresh supervisor state not used")
	}
	if got.Monitoring.FileReadThresholdMB != 50 {
		t.Errorf("monitoring threshold = %v, want the supervisor's 50", got.Monitoring.FileReadThresholdMB)
	}
}

// With no saved policy at all (an older coi or a non-session container), the
// resume proceeds only on a verifiably complete policy; anything else stays
// frozen with the way out named.
func TestUnfreezeContainer_NoSavedFileResumesOnlyWithCompletePolicy(t *testing.T) {
	const name = "coi-abc12345-1"
	for _, tc := range []struct {
		name     string
		intact   bool
		wantErrs []string
	}{
		{name: "complete policy resumes", intact: true},
		{
			name: "incomplete policy refuses with the way out", intact: false,
			wantErrs: []string{"coi container stop --force", "coi container start", "coi persist", "coi kill"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
			logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
			asked := stubPolicyIntact(t, tc.intact, true)

			err := executeArgs(t, "unfreeze", name)
			if want := []config.NetworkMode{config.NetworkModeRestricted}; !slices.Equal(*asked, want) {
				t.Errorf("intact check asked for %v, want %v with no saved policy", *asked, want)
			}
			b, _ := os.ReadFile(logPath)
			log := string(b)
			if len(tc.wantErrs) == 0 {
				if err != nil {
					t.Fatalf("err = %v, want success", err)
				}
				if callIndex(log, "start "+name) < 0 {
					t.Errorf("want the container resumed; calls:\n%s", log)
				}
				return
			}
			for _, want := range tc.wantErrs {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want %q", err, want)
				}
			}
			if err != nil && strings.Index(err.Error(), "coi container stop --force") > strings.Index(err.Error(), "coi container start") {
				t.Errorf("the remedy must stop the frozen container before starting it: %v", err)
			}
			if callIndex(log, "start "+name) >= 0 {
				t.Errorf("want the container never started; calls:\n%s", log)
			}
		})
	}
}
