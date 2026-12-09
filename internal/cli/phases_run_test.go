package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

func TestStartRunTimeoutMonitor_LogsToStderr(t *testing.T) {
	cfg := config.GetDefaultConfig()
	cfg.Limits.Runtime.MaxDuration = "1h"
	a := &App{cfg: cfg}

	var stderr string
	stdout := captureOutput(t, &os.Stdout, func() {
		stderr = captureOutput(t, &os.Stderr, func() {
			mon := a.startRunTimeoutMonitor(t.Context(), "coi-run-timeout")
			if mon == nil {
				t.Fatal("max_duration set: want a timeout monitor")
			}
			mon.Stop()
		})
	})

	if want := "[limits] Container will auto-stop after 1h0m0s\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want it empty", stdout)
	}
}

func TestRunCommandPhase_MaxDurationExitCode(t *testing.T) {
	for _, tc := range []struct {
		name, maxDuration string
		autoStop          bool
		exec              string
		wantCode          int
		wantLine, notLine string
	}{
		{
			name: "stopped at max_duration", maxDuration: "100ms", autoStop: true,
			exec:     `while [ ! -f "$STOPPED" ]; do sleep 0.05; done; exit 143`,
			wantCode: 124, wantLine: "Command stopped: max_duration reached", notLine: "exited with code",
		},
		{
			name: "auto_stop off keeps the command's code", maxDuration: "100ms", autoStop: false,
			exec:     `sleep 0.5; exit 143`,
			wantCode: 143, wantLine: "Command exited with code 143", notLine: "max_duration reached",
		},
		{
			name: "no limit keeps the command's code", exec: `exit 143`,
			wantCode: 143, wantLine: "Command exited with code 143", notLine: "max_duration reached",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("STOPPED", filepath.Join(t.TempDir(), "stopped"))
			fakeIncusCases(t, "c1", "", "", `  *" exec "*) `+tc.exec+` ;;
  *"stop c1"*) touch "$STOPPED" ;;
`)
			cfg := config.GetDefaultConfig()
			cfg.Limits.Runtime.MaxDuration = tc.maxDuration
			cfg.Limits.Runtime.AutoStop = &tc.autoStop
			a := &App{cfg: cfg}
			s := &runState{containerName: "c1", containerWorkspace: "/workspace"}

			var err error
			stderr := captureOutput(t, &os.Stderr, func() {
				_, err = a.runCommandPhase([]string{"true"}, s).Run(t.Context())
			})

			var ece *ExitCodeError
			if !errors.As(err, &ece) || ece.Code != tc.wantCode {
				t.Fatalf("err = %v, want exit code %d; stderr:\n%s", err, tc.wantCode, stderr)
			}
			if !strings.Contains(stderr, tc.wantLine) || strings.Contains(stderr, tc.notLine) {
				t.Errorf("stderr = %q, want %q and no %q", stderr, tc.wantLine, tc.notLine)
			}
		})
	}
}
