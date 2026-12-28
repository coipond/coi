package cli

import (
	"context"
	"fmt"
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

// coi run plants and records the decoys in the timezone exec, before the
// monitor starts. Only a reused container has a record to read.
func TestRunPhases_PlantCanariesBeforeMonitor(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		t.Run(fmt.Sprintf("restarted=%v", restarted), func(t *testing.T) {
			name := fmt.Sprintf("run-canary-%v", restarted)
			fakeBridgeHost(t, name, "incusbr0")
			logPath := fakeIncusCases(t, name, "config:\n  user.coi.canaries: edited\n", "", `  *"exec "*" bash -s") grep -q setpriv && echo "coi:canary 0 planted"; exit 0 ;;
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
			cfg.Network.Mode = config.NetworkModeOpen
			cfg.Monitoring.CanaryFiles = boolPtr(true)
			cfg.Monitoring.CanaryPaths = &[]string{"notes.txt"}
			a := &App{cfg: cfg}
			s := &runState{containerName: name, absWorkspace: t.TempDir(), mgr: container.NewManager(name), wasRestarted: restarted}
			p := &session.Pipeline{}
			defer p.Teardown()
			stderr := captureOutput(t, &os.Stderr, func() {
				if err := p.Run(t.Context(), a.applyNetworkRunPhase(s), a.startMonitoringRunPhase(s)); err != nil {
					t.Error(err)
				}
			})
			if n := strings.Count(atStart, " bash -s\n"); n != 1 {
				t.Errorf("%d guest scripts before the monitor started, want 1:\n%s", n, atStart)
			}
			home := "/home/" + container.CodeUser
			record := `user.coi.canaries=[{"path":"` + home + `/notes.txt"`
			planted := "Planted canary file " + home + "/notes.txt"
			unread := "Warning: no canary files planted: read the ones planted before"
			if got := strings.Contains(atStart, record); got == restarted {
				t.Errorf("recorded before the monitor started = %v, want %v:\n%s", got, !restarted, atStart)
			}
			if strings.Contains(stderr, planted) == restarted || strings.Contains(stderr, unread) != restarted {
				t.Errorf("stderr = %q, want the plant on a new container, the unreadable record on a reused one", stderr)
			}
		})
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
