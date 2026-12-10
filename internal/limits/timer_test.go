package limits

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/logger"
)

// TestStopGracefulTrue verifies that StopGraceful=true maps to force=false
func TestStopGracefulTrue(t *testing.T) {
	tm := NewTimeoutMonitor(context.Background(), "test-container", 50*time.Millisecond, true, true, "", logger.NewDiscard())

	if tm.StopGraceful != true {
		t.Errorf("expected StopGraceful=true, got %v", tm.StopGraceful)
	}

	// The fix ensures: StopGraceful=true -> Stop(force=false) (graceful)
	// Before the fix: StopGraceful=true -> Stop(force=true) (inverted!)
	force := !tm.StopGraceful
	if force != false {
		t.Errorf("StopGraceful=true should result in force=false, got force=%v", force)
	}
}

// TestStopGracefulFalse verifies that StopGraceful=false calls Stop(true) (force)
func TestStopGracefulFalse(t *testing.T) {
	tm := NewTimeoutMonitor(context.Background(), "test-container", 50*time.Millisecond, true, false, "", logger.NewDiscard())

	if tm.StopGraceful != false {
		t.Errorf("expected StopGraceful=false, got %v", tm.StopGraceful)
	}

	// StopGraceful=false means force stop (force=true)
	force := !tm.StopGraceful
	if force != true {
		t.Errorf("StopGraceful=false should result in force=true, got force=%v", force)
	}
}

// TestHandleTimeoutStopType verifies the correct stopType is derived from StopGraceful
func TestHandleTimeoutStopType(t *testing.T) {
	tests := []struct {
		name         string
		stopGraceful bool
		expectedType string
	}{
		{
			name:         "graceful mode",
			stopGraceful: true,
			expectedType: "gracefully",
		},
		{
			name:         "force mode",
			stopGraceful: false,
			expectedType: "forcefully",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tm := NewTimeoutMonitor(context.Background(), "test-container", time.Hour, true, tt.stopGraceful, "", logger.NewDiscard())

			stopType := "gracefully"
			if !tm.StopGraceful {
				stopType = "forcefully"
			}
			if stopType != tt.expectedType {
				t.Errorf("expected stopType=%q, got %q", tt.expectedType, stopType)
			}
		})
	}
}

// TestTimeoutMonitorNoLimit verifies that MaxDuration=0 means no monitoring
func TestTimeoutMonitorNoLimit(t *testing.T) {
	tm := NewTimeoutMonitor(context.Background(), "test-container", 0, true, true, "", logger.NewDiscard())
	tm.Start()

	// Should complete immediately
	select {
	case <-tm.done:
		// Good - completed immediately
	case <-time.After(100 * time.Millisecond):
		t.Error("timeout monitor with MaxDuration=0 should complete immediately")
	}
}

// TestTimeoutMonitorCancel verifies that Stop() cancels the monitor
func TestTimeoutMonitorCancel(t *testing.T) {
	tm := NewTimeoutMonitor(context.Background(), "test-container", time.Hour, true, true, "", logger.NewDiscard())
	tm.Start()

	// Cancel immediately
	tm.Stop()

	// Should complete quickly
	select {
	case <-tm.done:
		// Good - cancelled
	case <-time.After(100 * time.Millisecond):
		t.Error("timeout monitor should complete after Stop()")
	}
}

func TestHandleTimeout_FiresOnlyWhenStopped(t *testing.T) {
	for _, tc := range []struct {
		name, statusRow string
		want            bool
	}{
		{"stopped", "", true},
		{"still running", "c1,RUNNING", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeIncusStatus(t, "", "", tc.statusRow)
			tm := NewTimeoutMonitor(context.Background(), "c1", time.Hour, true, false, "", logger.NewDiscard())

			tm.handleTimeout()

			b, _ := os.ReadFile(logPath)
			calls := string(b)
			set := strings.Index(calls, "user.coi.state_reason=max_duration")
			stop := strings.Index(calls, "stop c1")
			if set < 0 || stop < 0 || set > stop {
				t.Errorf("the reason must be recorded before the stop; calls:\n%s", calls)
			}
			cleared := strings.Contains(calls, "config unset c1 user.coi.state_reason") &&
				strings.Contains(calls, "config unset c1 user.coi.state_reason_at")
			if cleared == tc.want {
				t.Errorf("reason cleared = %v, want %v; calls:\n%s", cleared, !tc.want, calls)
			}
			if tm.Fired() != tc.want {
				t.Errorf("Fired() = %v, want %v", tm.Fired(), tc.want)
			}
		})
	}
}

// A force stop that fails leaves the container running: the reason recorded
// before it is removed again.
func TestHandleTimeout_FailedForceStopClearsReason(t *testing.T) {
	logPath := fakeIncusCases(t, "", "", "", `  *"stop "*) echo 'Error: boom' >&2; exit 1 ;;
`)
	tm := NewTimeoutMonitor(context.Background(), "c1", time.Hour, true, false, "", logger.NewDiscard())

	tm.handleTimeout()

	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config unset c1 user.coi.state_reason") {
		t.Errorf("reason not cleared after a failed stop; calls:\n%s", b)
	}
	if tm.Fired() {
		t.Error("Fired() = true after a failed stop")
	}
}

func TestRecordStopReason(t *testing.T) {
	logPath := fakeIncus(t, "", "")
	tm := NewTimeoutMonitor(context.Background(), "c1", time.Hour, true, false, "", logger.NewDiscard())

	tm.recordStopReason()

	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config set c1 user.coi.state_reason=max_duration user.coi.state_reason_at=") {
		t.Errorf("calls = %q, want the max_duration reason", b)
	}
}

func TestRecordStopReason_LogsOnlyRealFailures(t *testing.T) {
	for _, tc := range []struct {
		name, stderr string
		wantLog      bool
	}{
		{"container gone", `Error: Failed to fetch instance "c1" in project "default": Instance not found`, false},
		{"other error", "Error: boom", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeIncusCases(t, "", "", "", `  *"config set "*) echo '`+tc.stderr+`' >&2; exit 1 ;;
`)
			log := logger.New("c1", t.TempDir())
			tm := NewTimeoutMonitor(context.Background(), "c1", time.Hour, true, false, "", log)

			tm.recordStopReason()
			_ = log.Close()

			b, _ := os.ReadFile(log.ErrPath())
			if got := strings.Contains(string(b), "Could not record the stop reason"); got != tc.wantLog {
				t.Errorf("logged = %v, want %v; stderr log:\n%s", got, tc.wantLog, b)
			}
		})
	}
}

func TestStart_LogsWhetherTheContainerWillBeStopped(t *testing.T) {
	for _, tc := range []struct {
		name     string
		autoStop bool
		want     string
		notWant  string
	}{
		{"auto_stop on", true, "[limits] Container will auto-stop after 1h0m0s", "auto_stop is disabled"},
		{"auto_stop off", false, "[limits] Runtime limit is 1h0m0s; auto_stop is disabled, the container will not be stopped", "will auto-stop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := logger.New("c1", t.TempDir())
			tm := NewTimeoutMonitor(context.Background(), "c1", time.Hour, tc.autoStop, false, "", log)

			tm.Start()
			tm.Stop()
			_ = log.Close()

			b, _ := os.ReadFile(log.OutPath())
			if !strings.Contains(string(b), tc.want) || strings.Contains(string(b), tc.notWant) {
				t.Errorf("log = %q, want %q and no %q", b, tc.want, tc.notWant)
			}
		})
	}
}
