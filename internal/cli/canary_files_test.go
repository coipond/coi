package cli

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

func TestCanaryOptions(t *testing.T) {
	for _, tt := range []struct {
		monitoring, canaries *bool
		want                 bool
	}{
		{boolPtr(true), boolPtr(true), true},
		{boolPtr(false), boolPtr(true), false},
		{nil, boolPtr(true), false},
		{boolPtr(true), boolPtr(false), false},
		{boolPtr(true), nil, false},
	} {
		cfg := &config.Config{Monitoring: config.MonitoringConfig{Enabled: tt.monitoring, CanaryFiles: tt.canaries, CanaryPaths: &[]string{"a"}}}
		got := canaryOptions(cfg)
		if got.Enabled != tt.want || !slices.Equal(got.Paths, []string{"a"}) {
			t.Errorf("enabled=%v canary_files=%v: %+v, want Enabled %v and the configured paths",
				config.BoolVal(tt.monitoring), config.BoolVal(tt.canaries), got, tt.want)
		}
	}
}

// coi run plants and records the decoys before the monitor starts.
func TestStartMonitoringRunPhase_PlantsCanariesFirst(t *testing.T) {
	logPath := fakeIncusCases(t, "run-canary", "config: {}\n", "", `  *"exec "*" bash -s") cat >/dev/null; echo "coi:canary 0 planted" ;;
`)
	atStart := ""
	prev := startMonitorDaemon
	t.Cleanup(func() { startMonitorDaemon = prev })
	startMonitorDaemon = func(context.Context, monitor.DaemonConfig) (monitor.MonitorDaemon, error) {
		b, _ := os.ReadFile(logPath)
		atStart = string(b)
		return fakeMonitorDaemon{}, nil
	}
	cfg := ioWindowTestConfig()
	cfg.Monitoring.CanaryFiles = boolPtr(true)
	cfg.Monitoring.CanaryPaths = &[]string{"notes.txt"}
	a := &App{cfg: cfg}
	s := &runState{containerName: "run-canary", absWorkspace: t.TempDir(), mgr: container.NewManager("run-canary")}
	var teardown session.Teardown
	stderr := captureOutput(t, &os.Stderr, func() {
		var err error
		if teardown, err = a.startMonitoringRunPhase(s).Run(t.Context()); err != nil {
			t.Error(err)
		}
	})
	if teardown != nil {
		teardown()
	}
	if want := `user.coi.canaries=[{"path":"/home/` + container.CodeUser + `/notes.txt"`; !strings.Contains(atStart, want) {
		t.Errorf("incus calls before the monitor started lack %q:\n%s", want, atStart)
	}
	if !strings.Contains(stderr, "Planted canary file /home/"+container.CodeUser+"/notes.txt") {
		t.Errorf("stderr = %q, want the planted file", stderr)
	}
}

// A bad canary_paths from the profile applied last fails both launch paths
// with the config exit code, before any container work.
func TestLaunch_InvalidCanaryPaths(t *testing.T) {
	const profile = "[monitoring]\ncanary_paths = [\"../x\"]\n"
	check := func(t *testing.T, err error, logPath string) {
		t.Helper()
		if err == nil || ExitCodeFor(err) != 5 || !strings.Contains(err.Error(), `canary_paths entry "../x"`) {
			t.Errorf("err = %v, want exit 5 naming the entry", err)
		}
		if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "init ") {
			t.Errorf("a container was created:\n%s", b)
		}
	}
	setup := func(t *testing.T) (*App, string) {
		logPath := fakeIncusCases(t, "no-such", "", "", "")
		cfg := loadOnDemandWithProfiles(t, "[defaults]\nprofile = \"work\"\n", map[string]string{"work": profile})
		return &App{cfg: cfg, workspace: t.TempDir()}, logPath
	}
	t.Run("run", func(t *testing.T) {
		a, logPath := setup(t)
		runCmd.SetContext(t.Context())
		check(t, a.runCommand(runCmd, []string{"true"}), logPath)
	})
	t.Run("shell", func(t *testing.T) {
		a, logPath := setup(t)
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", "", "")
		cmd.Flags().StringVar(&a.resume, "resume", "", "")
		cmd.Flags().StringVar(&a.continueSession, "continue", "", "")
		cmd.Flags().IntVar(&a.slot, "slot", 0, "")
		check(t, (&session.Pipeline{}).Run(t.Context(), a.configureSessionPhase(cmd, &shellState{absWorkspace: t.TempDir()})), logPath)
	})
}

// The shell hands the canaries to session.Setup.
func TestConfigureSessionPhase_PassesCanaries(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"coi-default"}]}]' ;;
`)
	a := &App{cfg: loadOnDemandWithProfiles(t, "[monitoring]\nenabled = true\ncanary_files = true\ncanary_paths = [\"mine\"]\n", nil)}
	cmd := &cobra.Command{Use: "shell"}
	cmd.Flags().StringVar(&a.profile, "profile", "", "")
	cmd.Flags().StringVar(&a.resume, "resume", "", "")
	cmd.Flags().StringVar(&a.continueSession, "continue", "", "")
	cmd.Flags().IntVar(&a.slot, "slot", 0, "")
	s := &shellState{absWorkspace: t.TempDir()}
	teardown, err := a.configureSessionPhase(cmd, s).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer teardown()
	if got := s.setupOpts.Canaries; !got.Enabled || !slices.Equal(got.Paths, []string{"mine"}) {
		t.Errorf("Canaries = %+v, want the configured ones", got)
	}
}

func TestPrintProfileMonitoring_Canaries(t *testing.T) {
	p := &config.ProfileConfig{Monitoring: &config.MonitoringConfig{CanaryFiles: boolPtr(true), CanaryPaths: &[]string{"a", "b"}}}
	out := captureOutput(t, &os.Stdout, func() { printProfileMonitoring(p) })
	if want := "[monitoring]\ncanary_files = true\ncanary_paths = [\"a\", \"b\"]\n"; !strings.Contains(out, want) {
		t.Errorf("output %q does not contain %q", out, want)
	}
}
