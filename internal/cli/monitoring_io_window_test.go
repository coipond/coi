package cli

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/nftmonitor"
	"github.com/coipond/coi/internal/session"
)

// The monitor's start-up I/O window (see Detector.WithIOStartupWindow) must be
// open where a tool starts right after the monitor — coi shell, coi run
// --prompt, the supervisor — and closed where the command is arbitrary (coi
// run command mode), so a tool's cold start-up read is not mistaken for a
// large-I/O threat while a scripted command's real burst is still reported at
// once. The Detector honours the flag; these tests pin which value each
// caller passes, by capturing the DaemonConfig it builds.

// fakeMonitorDaemon stands in for the security monitor daemon: these tests
// only check the config each caller passes, and a real daemon would poll a
// container that does not exist.
type fakeMonitorDaemon struct{}

func (fakeMonitorDaemon) Stop() error { return nil }

// captureDaemonConfigs replaces the daemon start for the test and returns the
// DaemonConfigs the callers build.
func captureDaemonConfigs(t *testing.T) <-chan monitor.DaemonConfig {
	t.Helper()
	cfgs := make(chan monitor.DaemonConfig, 4)
	prev := startMonitorDaemon
	t.Cleanup(func() { startMonitorDaemon = prev })
	startMonitorDaemon = func(_ context.Context, cfg monitor.DaemonConfig) (monitor.MonitorDaemon, error) {
		cfgs <- cfg
		return fakeMonitorDaemon{}, nil
	}
	return cfgs
}

// nextDaemonConfig returns the config the monitor start just built.
func nextDaemonConfig(t *testing.T, cfgs <-chan monitor.DaemonConfig) monitor.DaemonConfig {
	t.Helper()
	select {
	case cfg := <-cfgs:
		return cfg
	case <-time.After(5 * time.Second):
		t.Fatal("no monitor daemon start was captured")
		return monitor.DaemonConfig{}
	}
}

// ioWindowTestConfig enables monitoring on an open network: without Incus the
// monitors' firewall helpers must stay inert, and open mode keeps them so.
func ioWindowTestConfig() *config.Config {
	on := true
	return &config.Config{
		Monitoring: config.MonitoringConfig{Enabled: &on},
		Network:    config.NetworkConfig{Mode: config.NetworkModeOpen},
	}
}

// startSessionMonitoring must pass its ioStartupWindow argument through to
// the daemon config; hard-coding either value here blinds some caller.
func TestStartSessionMonitoringIOStartupWindow(t *testing.T) {
	cfgs := captureDaemonConfigs(t)
	a := &App{cfg: ioWindowTestConfig()}
	var mon monitor.MonitorDaemon
	var nft nftmonitor.NFTMonitorDaemon
	teardown := a.startSessionMonitoring(context.Background(), "c", t.TempDir(), false, logger.NewDiscard(), &mon, &nft)
	if teardown == nil {
		t.Fatal("monitoring is enabled: startSessionMonitoring returned no teardown")
	}
	defer teardown()

	if cfg := nextDaemonConfig(t, cfgs); cfg.IOStartupWindow {
		t.Error("DaemonConfig.IOStartupWindow = true, want the caller's false")
	}
}

// coi run command mode must report large I/O from the first interval (window
// closed); coi run --prompt starts a tool right after the monitor, so its
// window must be open.
func TestStartMonitoringRunPhaseIOStartupWindow(t *testing.T) {
	for _, promptMode := range []bool{false, true} {
		cfgs := captureDaemonConfigs(t)
		a := &App{cfg: ioWindowTestConfig()}
		s := &runState{containerName: "c", absWorkspace: t.TempDir(), promptMode: promptMode}
		teardown, err := a.startMonitoringRunPhase(s).Run(context.Background())
		if err != nil {
			t.Fatalf("promptMode=%v: start-monitoring phase: %v", promptMode, err)
		}
		if cfg := nextDaemonConfig(t, cfgs); cfg.IOStartupWindow != promptMode {
			t.Errorf("promptMode=%v: DaemonConfig.IOStartupWindow = %v, want %v",
				promptMode, cfg.IOStartupWindow, promptMode)
		}
		if teardown != nil {
			teardown()
		}
	}
}

// coi shell starts a tool right after the monitor, so its window must be
// open — also when the supervisor cannot start and the phase monitors
// in-process.
func TestStartMonitoringPhaseIOStartupWindow(t *testing.T) {
	cfgs := captureDaemonConfigs(t)
	prev := startSupervisorProcess
	t.Cleanup(func() { startSupervisorProcess = prev })
	startSupervisorProcess = func(exe, statePath, logPath string) error {
		return errors.New("test: no supervisor")
	}

	a := &App{cfg: ioWindowTestConfig()}
	s := &shellState{
		absWorkspace: t.TempDir(),
		result:       &session.SetupResult{ContainerName: "c", Logger: logger.NewDiscard()},
	}
	teardown, err := a.startMonitoringPhase(s).Run(context.Background())
	if err != nil {
		t.Fatalf("start-monitoring phase: %v", err)
	}
	if cfg := nextDaemonConfig(t, cfgs); !cfg.IOStartupWindow {
		t.Error("coi shell: DaemonConfig.IOStartupWindow = false, want true")
	}
	if teardown != nil {
		teardown()
	}
}

// The supervisor always watches a session's container, so its window must be
// open.
func TestStartSupervisedMonitoringIOStartupWindow(t *testing.T) {
	cfgs := captureDaemonConfigs(t)
	a := &App{cfg: ioWindowTestConfig()}
	teardown := a.startSupervisedMonitoring(context.Background(),
		supervisorState{ContainerName: "c", WorkspacePath: t.TempDir()}, logger.NewDiscard())
	if teardown == nil {
		t.Fatal("monitoring is enabled: startSupervisedMonitoring returned no teardown")
	}
	defer teardown()

	if cfg := nextDaemonConfig(t, cfgs); !cfg.IOStartupWindow {
		t.Error("supervisor: DaemonConfig.IOStartupWindow = false, want true")
	}
}
